//! La capa de política del cortafuegos: decide **qué pids enrolar** desde la
//! política del usuario, y cablea el conector de procesos y la pantalla de
//! Configuración al mapa BPF (M0 del #93, PR2).
//!
//! # Qué separa este módulo
//!
//! Lo testeable sin root vive en las funciones puras —[`decidir`], y la
//! contabilidad de [`super::Enforcer`]— y se prueba con el motor de mentira. El
//! I/O privilegiado —leer `/proc` para resolver el uid real y el ejecutable de
//! un pid, tomar el candado del enforcer— queda como adapter fino acá. Por eso
//! `decidir` no toca nada y `atender_evento` sólo la envuelve con la lectura.
//!
//! # F3 — se clava por uid **real**
//!
//! El programa BPF lee `bpf_get_current_uid_gid()`, que es el uid **real** del
//! syscall. Así que al enrolar un pid se usa su uid real
//! ([`crate::procesos::uid_real_de`], el primer campo de `Uid:` en
//! `/proc/<pid>/status`), nunca el efectivo ni el dueño de `/proc/<pid>/exe`: un
//! binario setuid o un proceso que cambió su uid real tiene que seguir cortado,
//! y con la clave equivocada se escaparía sin que nada falle.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use super::{Enforcer, MotorAya, MotorBpf};

/// Lo que el conector de procesos observó de un pid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evento {
    /// `exec`: el proceso cambió de ejecutable; se reevalúa de cero.
    Exec,
    /// `fork`: nació un hijo. Hereda el ejecutable del padre hasta que haga
    /// `exec`, así que evaluar su propio `/proc/<pid>/exe` (== el del padre) es
    /// la herencia de política por árbol que pide el diseño.
    Fork,
    /// `exit`: el proceso salió; su marca se limpia.
    Exit,
}

/// Qué hacer con un pid ante un evento, según si su ejecutable está cortado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accion {
    Bloquear,
    Limpiar,
    Nada,
}

/// La regla pura, sin tocar `/proc` ni el mapa: dado el evento y si el
/// ejecutable del pid está cortado, qué corresponde.
///
/// - `exec`: reevaluar. Cortado → marcar; no cortado → limpiar, por si el pid
///   venía marcado de un ejecutable anterior (re-exec del mismo número).
/// - `fork`: cortado → marcar (herencia del árbol); no cortado → nada, un hijo
///   recién nacido no tenía marca que limpiar.
/// - `exit`: limpiar siempre, pase lo que pase con el ejecutable.
pub fn decidir(evento: Evento, cortado: bool) -> Accion {
    match evento {
        Evento::Exec => {
            if cortado {
                Accion::Bloquear
            } else {
                Accion::Limpiar
            }
        }
        Evento::Fork => {
            if cortado {
                Accion::Bloquear
            } else {
                Accion::Nada
            }
        }
        Evento::Exit => Accion::Limpiar,
    }
}

/// El cortafuegos cargado, compartido entre el conector de procesos (un hilo) y
/// la pantalla de Configuración (el servicio async). `None` cuando no se pudo
/// cargar: el daemon lo registró ruidoso al arrancar y acá no se hace nada.
///
/// `Mutex` de `std` y no de tokio porque `block`/`unblock` son syscalls cortas y
/// sincrónicas; el candado nunca se sostiene a través de un `.await` (el barrido
/// de `/proc` del servicio corre en `spawn_blocking`).
pub type EnforcerCompartido = Arc<Mutex<Option<Enforcer>>>;

/// `uid → {ejecutables con la red cortada}`. Es lo que el conector consulta por
/// cada `exec`/`fork`: una búsqueda barata, sin leer la política del disco en el
/// camino caliente. Lo arma el arranque y lo mantiene `SetPermission(network)`.
pub type RedCortada = Arc<Mutex<HashMap<u32, HashSet<String>>>>;

/// El candado que serializa el barrido de pids vivos ([`resincronizar`]): foto de
/// `/proc` y su aplicación al enforcer bajo el mismo candado. No guarda nada, sólo
/// ordena los barridos; por eso envuelve `()`.
pub type BarridoCompartido = Arc<Mutex<()>>;

/// El cortafuegos y el conjunto de red cortada, juntos para pasarlos de una vez
/// al conector y al servicio. Los dos son `Arc`, así que clonarlo comparte.
///
/// Genérico sobre [`MotorBpf`] —con `MotorAya` por omisión, que es lo que usa el
/// daemon— para que los adapters que lo reciben (`atender_evento`,
/// `resincronizar`) se puedan probar con el cortafuegos de mentira.
pub struct Contexto<M: MotorBpf = MotorAya> {
    pub enforcer: Arc<Mutex<Option<Enforcer<M>>>>,
    pub red: RedCortada,
    /// Serializa el barrido de pids vivos ([`resincronizar`]): foto de `/proc`
    /// **más** su aplicación al enforcer bajo un mismo candado, para que dos
    /// barridos no saquen la foto en un orden y la apliquen en el opuesto. Es un
    /// candado aparte del enforcer a propósito: el del enforcer se toma sólo para
    /// aplicar, no durante todo el escaneo de `/proc`. Compartido (es un `Arc`),
    /// así que todos los clones del contexto —y por lo tanto todos los barridos—
    /// contienden el mismo. Ver [`resincronizar`] para la carrera que cierra
    /// (#142).
    pub barrido: BarridoCompartido,
    /// La política de bloqueo por dominio (M2): `uid → binary → {dominios}`. La
    /// consulta `atender_evento` en cada exec/fork para enrolar los pids de un
    /// binario con regla de dominio.
    pub dominios: super::dominio::DominiosBloqueados,
    /// El snoop de DNS (M2): `(uid, IP) → dominio`. De acá salen las IPs a cortar
    /// para un dominio bloqueado. El daemon nunca resuelve, sólo observa.
    pub dns: super::dns::ModeloDnsCompartido,
}

// `Clone` a mano: `#[derive(Clone)]` exigiría `M: Clone`, y el enforcer no lo es
// —vive detrás de un `Arc`, que sí se clona—.
impl<M: MotorBpf> Clone for Contexto<M> {
    fn clone(&self) -> Self {
        Self {
            enforcer: Arc::clone(&self.enforcer),
            red: Arc::clone(&self.red),
            barrido: Arc::clone(&self.barrido),
            dominios: Arc::clone(&self.dominios),
            dns: Arc::clone(&self.dns),
        }
    }
}

/// Si el ejecutable `binary` está cortado para `uid`.
pub fn esta_cortado(red: &RedCortada, uid: u32, binary: &str) -> bool {
    red.lock()
        .map(|m| m.get(&uid).is_some_and(|s| s.contains(binary)))
        .unwrap_or(false)
}

/// Prende o apaga el corte de un ejecutable para un uid en el conjunto. Lo llama
/// `SetPermission(network)` tras guardar la política, para que los `exec`
/// futuros ya vean el cambio sin releer el disco.
pub fn fijar(red: &RedCortada, uid: u32, binary: &str, cortado: bool) {
    let Ok(mut m) = red.lock() else { return };
    if cortado {
        m.entry(uid).or_default().insert(binary.to_string());
    } else if let Some(set) = m.get_mut(&uid) {
        set.remove(binary);
        if set.is_empty() {
            m.remove(&uid);
        }
    }
}

/// El uid real y el ejecutable canonicalizado de un pid vivo, o `None` si ya no
/// está. El ejecutable se canonicaliza para que coincida con la ruta que guarda
/// la política (que también la canonicaliza en `PinnedCaller`).
pub(crate) fn identidad_de(pid: u32) -> Option<(u32, String)> {
    let uid = crate::procesos::uid_real_de(pid)?;
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    Some((uid, exe.to_string_lossy().into_owned()))
}

/// El *starttime* del pid: el campo 22 de `/proc/PID/stat`, en ticks desde el
/// arranque del sistema. Es **único por encarnación** del pid —un pid reciclado para
/// otro proceso tiene otro starttime—, así que la guarda del barrido lo usa para
/// detectar un reciclaje y no conservar el corte de un dueño que ya salió (#154 F2).
/// `None` si no se puede leer (el pid ya no está). Un `exec` **conserva** el starttime
/// (es la misma tarea): no distingue un `exec` perdido, límite documentado en la guarda.
pub(crate) fn read_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // El campo 2 (`comm`) va entre paréntesis y puede traer espacios y paréntesis, así
    // que se corta después del ÚLTIMO ')'. Lo que sigue arranca en el campo 3
    // (`state`), de modo que el starttime (campo 22) es el índice 19 de esa cola.
    let tail = stat.rsplit_once(')')?.1;
    tail.split_whitespace().nth(19)?.parse().ok()
}

/// Aplica una acción sobre el enforcer compartido, registrando ruidoso cualquier
/// fallo (fail-closed: un corte que no se pudo aplicar no pasa en silencio).
fn aplicar<M: MotorBpf>(
    ctx: &Contexto<M>,
    accion: Accion,
    uid: u32,
    pid: u32,
    exe: &str,
    start_time: u64,
) {
    if accion == Accion::Nada {
        return;
    }
    let Ok(mut guard) = ctx.enforcer.lock() else {
        return;
    };
    let Some(enf) = guard.as_mut() else {
        return; // el cortafuegos no se cargó; ya se avisó al arrancar
    };
    let resultado = match accion {
        // Se anota la identidad (exe + starttime) al marcar para que el barrido pueda
        // decidir después si el pid sigue cortado sin re-leer su `/proc/PID/exe`, y
        // detectar un reciclaje por el starttime (#154). `Limpiar` los ignora.
        Accion::Bloquear => enf.block_with_identity(uid, pid, exe, start_time),
        Accion::Limpiar => enf.limpiar(pid),
        Accion::Nada => return,
    };
    if let Err(e) = resultado {
        tracing::error!("Cortafuegos: {e}");
    }
}

/// Atiende un evento del conector: resuelve la identidad del pid (salvo en
/// `exit`, donde ya no está y el uid sale de lo anotado) y aplica la acción.
pub fn atender_evento<M: MotorBpf>(ctx: &Contexto<M>, evento: Evento, pid: u32) {
    if evento == Evento::Exit {
        // No se lee `/proc`: el proceso ya no está. `limpiar` reconstruye la
        // clave con el uid que anotó al marcarlo (la identidad anotada no hace falta).
        aplicar(ctx, Accion::Limpiar, 0, pid, "", 0);
        return;
    }
    let Some((uid, exe)) = identidad_de(pid) else {
        return;
    };
    // El starttime del pid vivo, para anotarlo con el corte y poder detectar después
    // un reciclaje del pid (#154 F2). `0` si no se puede leer (= desconocido, nunca
    // cuenta como reciclaje en la guarda).
    let start_time = read_start_time(pid).unwrap_or(0);
    let cortado = esta_cortado(&ctx.red, uid, &exe);
    aplicar(ctx, decidir(evento, cortado), uid, pid, &exe, start_time);

    // M2 — bloqueo por dominio: enrola/reconcilia los pids de un binario con regla
    // de dominio con las IPs que el snoop resolvió. Para un binario sin reglas y un
    // pid no enrolado no hace nada. Aditivo al kill-switch de M0 de arriba.
    super::dominio::reconciliar_pid(ctx, uid, pid, &exe, super::dominio::ahora_epoch());
}

/// Las dos fotos de `/proc` que [`barrer_proc`] arma para
/// [`super::Enforcer::reconcile_with`]: el **estado deseado** (`pid → (uid, exe,
/// arranque)` de los cortados: el uid real, el ejecutable y el *starttime* con que
/// corresponde marcarlos) y el conjunto de **pids vivos** (los que tienen entrada
/// `/proc/PID`). El ejecutable viaja en el estado deseado para que el enforcer lo
/// **anote al marcar** y pueda decidir después si un pid marcado sigue cortado sin
/// re-leer su `/proc/PID/exe` —que puede mentir si el binario se borró, renombró o
/// quedó ilegible— (#154); el starttime, para detectar un reciclaje del pid (#154 F2).
type FotoProc = (HashMap<u32, (u32, String, u64)>, HashSet<u32>);

/// Barre `/proc` y devuelve dos fotos para [`super::Enforcer::reconcile_with`]: el
/// **estado deseado** (`pid → (uid, exe)` de los procesos vivos cuyo ejecutable está
/// cortado para su uid) y el conjunto de **pids vivos** (todo pid con entrada
/// `/proc/PID`). El segundo lo usa `reconciliar` para distinguir, entre sus
/// sobrantes, un pid que sigue vivo —al que hay que conservarle el bloqueo de
/// dominio (#150)— de uno muerto —al que hay que limpiar entero—. La liveness es
/// la **existencia del directorio `/proc/PID`**, no la del ejecutable: un líder
/// multihilo cuyo hilo principal ya salió deja `/proc/PID` (entrada zombie) pero
/// `/proc/PID/exe` da `ENOENT`, y ese proceso sigue vivo; mirar el ejecutable lo
/// tomaría por muerto y le bajaría el dominio estando vivo. La usan el barrido
/// inicial al arrancar y la resincronización cuando el usuario cambia el switch.
///
/// Devuelve `None` si no se pudo **enumerar** `/proc` (el `read_dir` falló): una
/// foto vacía no se distingue de «no hay ningún proceso vivo», y
/// [`super::Enforcer::reconciliar`] la leería como que todo lo marcado sobra y le
/// bajaría el corte —fail-open: la red de los cortados se reabriría sólo porque
/// `/proc` no se pudo leer—. Mejor no entregar foto; el llamador saltea el
/// reconcile esa vuelta. Lo mismo si el iterador de `ReadDir` devuelve un error a
/// mitad del escaneo (un `getdents` fallido tras abrir el directorio): la foto
/// quedaría **parcial** —faltarían los procesos no escaneados— y una foto parcial
/// es tan inservible como una vacía, así que también se devuelve `None`. Una
/// entrada suelta ilegible (un pid que salió entre el `read_dir` y el
/// `identidad_de`) sí se saltea con `continue`: es un proceso que ya no está, no
/// una foto inservible.
pub fn barrer_proc(red: &RedCortada) -> Option<FotoProc> {
    // La identidad de producción es el uid + exe de `identidad_de` más el starttime de
    // `read_start_time` (`0` si no se puede leer): el enforcer anota los tres al marcar.
    barrer_proc_con(red, |pid| {
        identidad_de(pid).map(|(uid, exe)| (uid, exe, read_start_time(pid).unwrap_or(0)))
    })
}

/// El cuerpo de [`barrer_proc`] con la lectura de identidad inyectable, para que
/// las pruebas puedan forzar que `identidad` falle sobre un pid **vivo** —el caso
/// del líder multihilo zombie, imposible de montar sobre el `/proc` real— y
/// comprobar que ese pid igual queda en `vivos`. En producción recibe el uid, exe y
/// starttime del pid (ver [`barrer_proc`]).
fn barrer_proc_con<F>(red: &RedCortada, identidad: F) -> Option<FotoProc>
where
    F: Fn(u32) -> Option<(u32, String, u64)>,
{
    let mut deseados = HashMap::new();
    let mut vivos = HashSet::new();
    let entradas = std::fs::read_dir("/proc").ok()?;
    for entrada in entradas {
        // Un error del iterador es una enumeración incompleta de `/proc`, no una
        // entrada que se pueda saltear: se descarta la foto entera (parcial =
        // inservible) para no tratar como sobrantes a los procesos que faltaron.
        let Ok(entrada) = entrada else {
            return None;
        };
        let Ok(nombre) = entrada.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = nombre.parse::<u32>() else {
            continue; // no es un pid: `/proc/self`, `/proc/stat`, …
        };
        // El directorio `/proc/PID` existe ⇒ el pid está vivo. Se anota ANTES de
        // `identidad`, que puede fallar para un proceso vivo (líder multihilo
        // zombie: `/proc/PID/exe` da `ENOENT`): la liveness no depende de poder
        // leer el ejecutable.
        vivos.insert(pid);
        if let Some((uid, exe, start_time)) = identidad(pid) {
            if esta_cortado(red, uid, &exe) {
                // La identidad (exe + starttime) viaja con el deseado: el enforcer la
                // anota al marcar para juzgar después si el pid sigue cortado sin
                // re-leer `/proc` (#154) y detectar un reciclaje por el starttime (F2).
                deseados.insert(pid, (uid, exe, start_time));
            }
        }
    }
    Some((deseados, vivos))
}

/// Barre `/proc` y reconcilia el enforcer contra lo que la política dice ahora.
/// Al arrancar (nada marcado → marca los vivos cortados) y al cambiar el switch
/// (marca lo que entró, limpia lo que salió). Pensada para correr fuera del
/// runtime async (en `spawn_blocking` o en el arranque).
///
/// Serializa foto y aplicación con `ctx.barrido`. La foto de `/proc` se saca
/// antes de tomar el candado del enforcer —a propósito, para no tenerlo durante
/// todo el escaneo—, así que ese candado ordena la **aplicación** pero no la
/// foto: sin más, dos barridos podrían sacar la foto en un orden y aplicarla en
/// el opuesto, y la foto vieja aplicada al final dejaría un pid descortado pese a
/// la última decisión (#142). Por eso foto **y** aplicación van bajo `barrido`:
/// el último barrido en tomarlo es el que deja el estado, y como su foto es la
/// más nueva, refleja el último `fijar`. `barrido` es un candado aparte del
/// enforcer para no sostener el del enforcer durante el escaneo.
pub fn resincronizar<M: MotorBpf>(ctx: &Contexto<M>) {
    resincronizar_con(ctx, barrer_proc);
}

/// El cuerpo de [`resincronizar`] con la foto inyectable, para que las pruebas
/// puedan forzar un orden de foto/aplicación sin depender de `/proc`. El candado
/// de barrido se toma alrededor de la foto y de la aplicación, que es lo que
/// cierra la carrera; una prueba que quite esa serialización (el `lock`) tiene
/// que ver divergir dos barridos con fotos opuestas.
fn resincronizar_con<M, F>(ctx: &Contexto<M>, foto: F)
where
    M: MotorBpf,
    F: FnOnce(&RedCortada) -> Option<FotoProc>,
{
    let Ok(_barrido) = ctx.barrido.lock() else {
        return;
    };
    let Some((deseados, _vivos)) = foto(&ctx.red) else {
        // La foto de `/proc` no se pudo tomar (ver [`barrer_proc`]): se saltea el
        // reconcile esta vuelta en vez de aplicar una foto vacía que trataría cada
        // pid marcado como sobrante y le bajaría el corte (fail-open). El próximo
        // barrido —al reabrir la app de Configuración o al re-cambiar el switch—
        // reintenta.
        tracing::warn!(
            "Cortafuegos: no se pudo enumerar /proc; se saltea la resincronización esta vuelta"
        );
        return;
    };
    let Ok(mut guard) = ctx.enforcer.lock() else {
        return;
    };
    let Some(enf) = guard.as_mut() else {
        return;
    };
    // Tres cierres que el reconcile consulta por pid, bajo el candado del enforcer:
    // - `vive`: liveness FRESCA (existe `/proc/PID`), no la de la foto. Con el candado
    //   tomado `self.marcados` está al día, así que releerla cierra la carrera entre la
    //   foto y los handlers de eventos —no re-marca un pid que ya salió, no descorta uno
    //   que un handler marcó tras la foto— (#152). Por eso la foto de `vivos` se ignora.
    // - `start_time_of`: el starttime vivo del pid (`None` si no se puede leer). La guarda
    //   rechaza conservar un corte sólo si prueba un reciclaje —starttime vivo legible y
    //   distinto al anotado—; así un pid reciclado tras un Exit perdido no hereda el corte
    //   del dueño viejo y el barrido vuelve a su auto-curado (#154 F2). Fail-closed.
    // - `still_cut`: si un `(uid, exe)` sigue cortado por la política viva
    //   (`ctx.red`). Deja conservar el M0 de un pid marcado y vivo cuyo exe anotado
    //   sigue cortado aunque su `/proc/PID/exe` actual sea ilegible/borrado/renombrado
    //   (#154). `red` se bloquea y libera dentro del cierre, nunca sostenido a través
    //   del enforcer (el orden es enforcer ⊃ red; nada toma red y después el enforcer).
    for e in enf.reconcile_with(
        &deseados,
        |pid| std::path::Path::new(&format!("/proc/{pid}")).exists(),
        read_start_time,
        |uid, exe| esta_cortado(&ctx.red, uid, exe),
    ) {
        tracing::error!("Cortafuegos (resincronización): {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// La regla de enrolado por evento, que es el corazón de la sincronización.
    /// `exec` reevalúa en los dos sentidos (marca si está cortado, limpia si
    /// no); `fork` sólo marca (hereda), nunca limpia a un recién nacido; `exit`
    /// limpia siempre.
    #[test]
    fn la_regla_de_enrolado_por_evento() {
        assert_eq!(decidir(Evento::Exec, true), Accion::Bloquear);
        assert_eq!(decidir(Evento::Exec, false), Accion::Limpiar);
        assert_eq!(decidir(Evento::Fork, true), Accion::Bloquear);
        assert_eq!(decidir(Evento::Fork, false), Accion::Nada);
        assert_eq!(decidir(Evento::Exit, true), Accion::Limpiar);
        assert_eq!(decidir(Evento::Exit, false), Accion::Limpiar);
    }

    fn red_vacia() -> RedCortada {
        Arc::new(Mutex::new(HashMap::new()))
    }

    #[test]
    fn fijar_prende_y_apaga_el_corte_por_uid() {
        let red = red_vacia();
        assert!(!esta_cortado(&red, 1000, "/home/x/a"));

        fijar(&red, 1000, "/home/x/a", true);
        assert!(esta_cortado(&red, 1000, "/home/x/a"));
        // No contagia a otro uid ni a otro binario.
        assert!(!esta_cortado(&red, 1001, "/home/x/a"));
        assert!(!esta_cortado(&red, 1000, "/home/x/b"));

        fijar(&red, 1000, "/home/x/a", false);
        assert!(!esta_cortado(&red, 1000, "/home/x/a"));
        // Al quedar sin binarios, el uid sale del mapa (no deja una entrada vacía).
        assert!(red.lock().unwrap().get(&1000).is_none());
    }

    /// Apagar un corte que no estaba no rompe nada y no crea una entrada.
    #[test]
    fn apagar_lo_que_no_estaba_no_hace_nada() {
        let red = red_vacia();
        fijar(&red, 1000, "/home/x/a", false);
        assert!(red.lock().unwrap().is_empty());
    }

    // ── Adapters contra el `/proc` vivo del propio proceso de la prueba ────────

    fn mi_uid() -> u32 {
        // SAFETY: `getuid` no tiene precondiciones y no falla.
        unsafe { libc::getuid() }
    }

    fn mi_exe() -> String {
        let exe = std::fs::read_link("/proc/self/exe").expect("ejecutable propio");
        std::fs::canonicalize(&exe)
            .unwrap_or(exe)
            .to_string_lossy()
            .into_owned()
    }

    fn ctx_con_falso(red: RedCortada) -> Contexto<crate::firewall::MotorFalso> {
        Contexto {
            enforcer: Arc::new(Mutex::new(Some(crate::firewall::enforcer_falso()))),
            red,
            barrido: Arc::new(Mutex::new(())),
            dominios: super::super::dominio::dominios_bloqueados_nuevo(HashMap::new()),
            dns: super::super::dns::modelo_dns_nuevo(),
        }
    }

    /// `barrer_proc` encuentra el proceso de la prueba si su ejecutable está
    /// cortado para su uid: ejercita la resolución de identidad y el recorrido de
    /// `/proc` sin root.
    #[test]
    fn barrer_proc_encuentra_el_proceso_propio_cortado() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let (deseados, vivos) = barrer_proc(&red).expect("/proc se tenía que poder leer");
        assert_eq!(
            deseados.get(&std::process::id()).map(|(uid, _, _)| *uid),
            Some(mi_uid()),
            "el proceso de la prueba tenía que aparecer como cortado"
        );
        assert_eq!(
            deseados
                .get(&std::process::id())
                .map(|(_, exe, _)| exe.as_str()),
            Some(mi_exe().as_str()),
            "y con el ejecutable con que se lo marca (para el chequeo de #154)"
        );
        assert!(
            vivos.contains(&std::process::id()),
            "y figurar entre los vivos"
        );
    }

    /// #150: `vivos` trae a todo pid vivo, esté cortado o no: es lo que permite a
    /// `reconciliar` distinguir un sobrante vivo de uno muerto.
    #[test]
    fn barrer_proc_lista_como_vivo_al_proceso_no_cortado() {
        let (deseados, vivos) = barrer_proc(&red_vacia()).expect("/proc se tenía que poder leer");
        assert!(!deseados.contains_key(&std::process::id()));
        assert!(
            vivos.contains(&std::process::id()),
            "un proceso vivo no cortado igual tiene que figurar en la foto de vivos"
        );
    }

    /// (Caracterización de #154, caso zombie/ENOENT; no roja.) Líder multihilo zombie: `/proc/PID` existe pero su ejecutable es ilegible
    /// (la identidad falla). La liveness viene de la entrada `/proc/PID`, no de
    /// poder leer el ejecutable: el pid igual queda en `vivos`, aunque no en `deseados`.
    #[test]
    fn barrer_proc_cuenta_como_vivo_al_pid_cuyo_ejecutable_es_ilegible() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let (deseados, vivos) =
            barrer_proc_con(&red, |_| None).expect("/proc se tenía que poder leer");
        assert!(
            vivos.contains(&std::process::id()),
            "el pid con exe ilegible sigue vivo: existe /proc/PID"
        );
        assert!(deseados.is_empty(), "sin identidad no hay nada que cortar");
    }

    /// Prueba de CARACTERIZACIÓN (no roja: `barrer_proc` no cambió). #154, caso borrado/reemplazado: `readlink` de `/proc/PID/exe` da el sufijo
    /// ` (deleted)`, una ruta que la política no corta. El pid vivo cae de `deseados`
    /// (el hueco está en la clasificación; el enforcer lo cubre con el exe anotado).
    #[test]
    fn barrer_proc_deja_fuera_de_deseados_al_pid_cuyo_ejecutable_fue_borrado() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let borrado = format!("{} (deleted)", mi_exe());
        let (deseados, vivos) = barrer_proc_con(&red, |_| Some((mi_uid(), borrado.clone(), 0)))
            .expect("/proc se tenía que poder leer");
        assert!(vivos.contains(&std::process::id()));
        assert!(
            !deseados.contains_key(&std::process::id()),
            "con el exe ` (deleted)` ya no clasifica como cortado"
        );
    }

    /// Prueba de CARACTERIZACIÓN (no roja: `barrer_proc` no cambió). #154, caso renombrado in-place: `mv` del binario en vivo hace que `readlink`
    /// dé otra ruta, que la política no corta. El pid vivo cae de `deseados`.
    #[test]
    fn barrer_proc_deja_fuera_de_deseados_al_pid_cuyo_ejecutable_fue_renombrado() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let renombrado = format!("{}2", mi_exe());
        let (deseados, vivos) = barrer_proc_con(&red, |_| Some((mi_uid(), renombrado.clone(), 0)))
            .expect("/proc se tenía que poder leer");
        assert!(vivos.contains(&std::process::id()));
        assert!(
            !deseados.contains_key(&std::process::id()),
            "con otra ruta ya no clasifica como cortado"
        );
    }

    /// Y con el conjunto vacío, nadie aparece —ni el proceso propio—.
    #[test]
    fn barrer_proc_no_incluye_lo_no_cortado() {
        assert!(!barrer_proc(&red_vacia())
            .expect("/proc se tenía que poder leer")
            .0
            .contains_key(&std::process::id()));
    }

    /// Un `exec` cortado marca el pid en el cortafuegos; el `exit` lo limpia. Es
    /// el camino entero —resolver identidad, decidir, aplicar— contra un
    /// cortafuegos de mentira.
    #[test]
    fn atender_un_exec_cortado_marca_el_pid_y_el_exit_lo_limpia() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let ctx = ctx_con_falso(red);
        let pid = std::process::id();

        atender_evento(&ctx, Evento::Exec, pid);
        assert_eq!(
            ctx.enforcer.lock().unwrap().as_ref().unwrap().marcados(),
            1,
            "el exec de un ejecutable cortado marca el pid"
        );

        atender_evento(&ctx, Evento::Exit, pid);
        assert_eq!(
            ctx.enforcer.lock().unwrap().as_ref().unwrap().marcados(),
            0,
            "el exit limpia la marca"
        );
    }

    /// Un `exec` de un ejecutable **no** cortado no marca nada.
    #[test]
    fn atender_un_exec_no_cortado_no_marca() {
        let ctx = ctx_con_falso(red_vacia());
        atender_evento(&ctx, Evento::Exec, std::process::id());
        assert_eq!(ctx.enforcer.lock().unwrap().as_ref().unwrap().marcados(), 0);
    }

    /// `resincronizar` marca los vivos cortados: barre `/proc`, encuentra el
    /// proceso propio y lo corta en el mapa del cortafuegos de mentira.
    #[test]
    fn resincronizar_marca_los_vivos_cortados() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let ctx = ctx_con_falso(red);
        resincronizar(&ctx);

        let guard = ctx.enforcer.lock().unwrap();
        let enf = guard.as_ref().unwrap();
        assert!(
            enf.marcados() >= 1,
            "tenía que marcar al menos el proceso de la prueba"
        );
        assert!(
            !enf.motor().insertados.is_empty(),
            "y de verdad escribió el mapa del cortafuegos"
        );
    }

    /// #154 de punta a punta con los cierres REALES de `resincronizar_con`
    /// (`/proc/PID` existe, `read_start_time`, `esta_cortado` sobre `ctx.red`): el pid
    /// propio quedó marcado con su identidad real y la foto de `/proc` ya no lo trae
    /// como deseado (su exe actual no clasifica). Sigue vivo, es la misma encarnación
    /// y su exe anotado sigue cortado: se conserva el corte.
    #[test]
    fn resincronizar_conserva_el_corte_del_pid_vivo_que_la_foto_ya_no_trae() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let ctx = ctx_con_falso(red);
        let pid = std::process::id();
        let start_time = read_start_time(pid).expect("el starttime propio se tiene que poder leer");
        ctx.enforcer
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .block_with_identity(mi_uid(), pid, &mi_exe(), start_time)
            .expect("M0");

        resincronizar_con(&ctx, |_| Some((HashMap::new(), HashSet::new())));

        let guard = ctx.enforcer.lock().unwrap();
        let enf = guard.as_ref().unwrap();
        assert_eq!(enf.marcados(), 1, "el pid vivo y cortado conserva el M0");
        assert!(
            enf.motor().quitados.is_empty(),
            "{:?}",
            enf.motor().quitados
        );
    }

    /// Contraparte con el starttime REAL: si el starttime anotado no es el del
    /// proceso vivo, el pid se recicló y el barrido le baja el corte viejo.
    #[test]
    fn resincronizar_baja_el_corte_si_el_starttime_anotado_no_es_el_del_pid_vivo() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let ctx = ctx_con_falso(red);
        let pid = std::process::id();
        let start_time = read_start_time(pid).expect("el starttime propio se tiene que poder leer");
        ctx.enforcer
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .block_with_identity(mi_uid(), pid, &mi_exe(), start_time + 1)
            .expect("M0");

        resincronizar_con(&ctx, |_| Some((HashMap::new(), HashSet::new())));

        let guard = ctx.enforcer.lock().unwrap();
        assert_eq!(guard.as_ref().unwrap().marcados(), 0);
    }

    /// `read_start_time` lee el starttime (campo 22) y devuelve `None` para un pid
    /// que no existe.
    #[test]
    fn leer_arranque_da_el_starttime_del_pid_propio_y_none_si_no_existe() {
        let a = read_start_time(std::process::id()).expect("starttime propio");
        assert!(a > 0, "el starttime de un proceso vivo no es 0");
        assert_eq!(read_start_time(std::process::id()), Some(a), "es estable");
        assert_eq!(read_start_time(u32::MAX), None);
    }

    /// #150: al apagar el switch de red de una app con regla de dominio, el barrido
    /// baja el corte total (M0) pero conserva el bloqueo de dominio (M2) del pid
    /// vivo: su regla de dominio no cambió. Contra el `/proc` real del proceso de
    /// la prueba (vivo, misma identidad).
    #[test]
    fn resincronizar_conserva_el_bloqueo_de_dominio_del_pid_vivo_al_apagar_el_switch() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let ctx = ctx_con_falso(red.clone());
        let pid = std::process::id();
        let ip = [192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        resincronizar(&ctx);
        {
            let mut guard = ctx.enforcer.lock().unwrap();
            let enf = guard.as_mut().unwrap();
            assert!(enf
                .reconciliar_dominio_pid(
                    mi_uid(),
                    pid,
                    &mi_exe(),
                    std::collections::HashSet::from([ip]),
                    true
                )
                .is_empty());
            assert_eq!(enf.dominio_marcados(), 1);
        }

        // El usuario apaga el switch de red: M0 baja, la regla de dominio sigue.
        fijar(&red, mi_uid(), &mi_exe(), false);
        resincronizar(&ctx);

        let guard = ctx.enforcer.lock().unwrap();
        let enf = guard.as_ref().unwrap();
        let k = (u64::from(mi_uid()) << 32) | u64::from(pid);
        assert_eq!(enf.marcados(), 0, "el corte total tiene que haber bajado");
        assert!(
            enf.motor().quitados.contains(&k),
            "M0 desmarcado en el mapa"
        );
        assert_eq!(
            enf.ips_dominio(pid),
            Some(vec![ip]),
            "el bloqueo de dominio del pid vivo tiene que seguir enrolado"
        );
        assert!(
            enf.motor().quitados_ip.is_empty(),
            "no se le quitó ninguna IP de dominio: {:?}",
            enf.motor().quitados_ip
        );
    }

    /// Sin cortafuegos cargado (enforcer en `None`) los adapters recorren su
    /// camino pero no tocan nada: el daemon degrada sin romperse.
    #[test]
    fn sin_cortafuegos_los_adapters_no_rompen() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let ctx: Contexto = Contexto {
            enforcer: Arc::new(Mutex::new(None)),
            red,
            barrido: Arc::new(Mutex::new(())),
            dominios: super::super::dominio::dominios_bloqueados_nuevo(HashMap::new()),
            dns: super::super::dns::modelo_dns_nuevo(),
        };
        atender_evento(&ctx, Evento::Exec, std::process::id());
        atender_evento(&ctx, Evento::Exit, std::process::id());
        resincronizar(&ctx);
    }

    /// Un `fork` de un ejecutable cortado marca al hijo: hereda el corte del
    /// árbol sin esperar a un `exec`.
    #[test]
    fn un_fork_de_un_ejecutable_cortado_hereda_el_corte() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let ctx = ctx_con_falso(red);
        atender_evento(&ctx, Evento::Fork, std::process::id());
        assert_eq!(ctx.enforcer.lock().unwrap().as_ref().unwrap().marcados(), 1);
    }

    /// Un `fork` de un ejecutable que no está cortado no marca nada.
    #[test]
    fn un_fork_de_un_ejecutable_no_cortado_no_marca() {
        let ctx = ctx_con_falso(red_vacia());
        atender_evento(&ctx, Evento::Fork, std::process::id());
        assert_eq!(ctx.enforcer.lock().unwrap().as_ref().unwrap().marcados(), 0);
    }

    /// Un `exec` a un ejecutable ya no cortado limpia la marca que el pid traía
    /// (el mismo número de pid que cambia de programa no arrastra el corte).
    #[test]
    fn un_exec_a_un_ejecutable_no_cortado_limpia_la_marca_vieja() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let ctx = ctx_con_falso(red.clone());
        atender_evento(&ctx, Evento::Exec, std::process::id());
        assert_eq!(ctx.enforcer.lock().unwrap().as_ref().unwrap().marcados(), 1);

        fijar(&red, mi_uid(), &mi_exe(), false);
        atender_evento(&ctx, Evento::Exec, std::process::id());
        assert_eq!(ctx.enforcer.lock().unwrap().as_ref().unwrap().marcados(), 0);
    }

    /// Un `exit` de un pid que nunca se marcó no es error ni toca el mapa.
    #[test]
    fn un_exit_de_un_pid_no_marcado_no_toca_el_mapa() {
        let ctx = ctx_con_falso(red_vacia());
        atender_evento(&ctx, Evento::Exit, 4_000_000);
        let guard = ctx.enforcer.lock().unwrap();
        assert!(guard.as_ref().unwrap().motor().quitados.is_empty());
    }

    /// F3/F4: el uid de la clave sale del `/proc` del pid (real), no de la
    /// política: el corte guardado para otro uid no alcanza a este proceso, y el
    /// que sí le corresponde escribe la clave `(uid real << 32 | pid)`.
    #[test]
    fn el_uid_de_la_clave_sale_del_proceso_y_no_de_la_politica() {
        let ajeno = mi_uid().wrapping_add(1);
        let red = red_vacia();
        fijar(&red, ajeno, &mi_exe(), true);
        let ctx = ctx_con_falso(red);
        atender_evento(&ctx, Evento::Exec, std::process::id());
        assert_eq!(
            ctx.enforcer.lock().unwrap().as_ref().unwrap().marcados(),
            0,
            "el corte de otro uid no puede alcanzar a este proceso"
        );
        assert!(!barrer_proc(&ctx.red)
            .expect("/proc se tenía que poder leer")
            .0
            .contains_key(&std::process::id()));

        fijar(&ctx.red, mi_uid(), &mi_exe(), true);
        atender_evento(&ctx, Evento::Exec, std::process::id());
        let guard = ctx.enforcer.lock().unwrap();
        let esperada = (u64::from(mi_uid()) << 32) | u64::from(std::process::id());
        assert_eq!(
            guard.as_ref().unwrap().motor().insertados,
            vec![(esperada, 1)]
        );
    }

    /// Fail-closed en el adapter: si el mapa está lleno el pid no figura como
    /// marcado (no se finge un corte que no está) y el evento no rompe nada.
    #[test]
    fn con_el_mapa_lleno_el_pid_no_figura_como_cortado() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let motor = crate::firewall::MotorFalso {
            falla_al_insertar: Some(aya::maps::MapError::SyscallError(aya::sys::SyscallError {
                call: "bpf_map_update_elem",
                io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            })),
            ..Default::default()
        };
        let enf = Enforcer::nuevo(crate::firewall::Firewall::con_motor(motor).unwrap());
        let ctx = Contexto {
            enforcer: Arc::new(Mutex::new(Some(enf))),
            red,
            barrido: Arc::new(Mutex::new(())),
            dominios: super::super::dominio::dominios_bloqueados_nuevo(HashMap::new()),
            dns: super::super::dns::modelo_dns_nuevo(),
        };
        atender_evento(&ctx, Evento::Exec, std::process::id());
        assert_eq!(ctx.enforcer.lock().unwrap().as_ref().unwrap().marcados(), 0);
    }

    /// Al apagar el switch, `resincronizar` limpia lo que quedó marcado.
    #[test]
    fn resincronizar_limpia_lo_que_dejo_de_estar_cortado() {
        let red = red_vacia();
        fijar(&red, mi_uid(), &mi_exe(), true);
        let ctx = ctx_con_falso(red.clone());
        resincronizar(&ctx);
        assert!(ctx.enforcer.lock().unwrap().as_ref().unwrap().marcados() >= 1);

        fijar(&red, mi_uid(), &mi_exe(), false);
        resincronizar(&ctx);
        let guard = ctx.enforcer.lock().unwrap();
        let enf = guard.as_ref().unwrap();
        assert_eq!(enf.marcados(), 0);
        let clave = (u64::from(mi_uid()) << 32) | u64::from(std::process::id());
        assert!(enf.motor().quitados.contains(&clave));
    }

    /// #148: `resincronizar` (lo que llama el barrido periódico) reintenta la
    /// clave huérfana de un pid que se re-bloqueó bajo otro uid, aunque no haya
    /// cambiado ningún switch.
    #[test]
    fn resincronizar_reintenta_la_clave_huerfana_de_un_pid_reciclado() {
        let ctx = ctx_con_falso(red_vacia());
        let pid = 4_000_003;
        {
            let mut guard = ctx.enforcer.lock().unwrap();
            let enf = guard.as_mut().unwrap();
            enf.bloquear(1000, pid).expect("uid viejo");
            enf.bloquear(2000, pid).expect("reciclado bajo otro uid");
            assert!(enf.hay_pendientes_m0());
        }

        resincronizar(&ctx);

        let guard = ctx.enforcer.lock().unwrap();
        let enf = guard.as_ref().unwrap();
        let huerfana = (1000u64 << 32) | u64::from(pid);
        assert!(
            enf.motor().quitados.contains(&huerfana),
            "la clave huérfana tiene que borrarse: {:?}",
            enf.motor().quitados
        );
        assert!(!enf.hay_pendientes_m0());
    }

    /// `barrer_proc` con un `/proc` legible entrega foto (`Some`). El camino `None`
    /// (el `read_dir` falla) no se puede forzar sobre el `/proc` real; lo cubre la
    /// prueba de `resincronizar_con` con una foto que devuelve `None`.
    #[test]
    fn barrer_proc_entrega_foto_cuando_proc_se_puede_leer() {
        let foto = barrer_proc(&red_vacia());
        assert!(foto.is_some(), "con /proc legible tiene que haber foto");
        assert!(!foto.unwrap().1.is_empty(), "y traer al menos algún vivo");
    }

    /// Fail-closed: si no se pudo tomar la foto de `/proc` (`None`), la
    /// resincronización NO reconcilia: un pid cortado (M0) y enrolado por dominio
    /// (M2) conserva su marca, su corte y su bloqueo. Con una foto vacía aplicada
    /// se lo trataría como sobrante y se le reabriría la red.
    #[test]
    fn resincronizar_sin_foto_de_proc_no_baja_ni_el_corte_ni_el_dominio() {
        let ctx = ctx_con_falso(red_vacia());
        let pid_cortado = 4_000_001;
        let pid_dominio = 4_000_002;
        let ip = [7u8; 16];
        {
            let mut guard = ctx.enforcer.lock().unwrap();
            let enf = guard.as_mut().unwrap();
            enf.bloquear(1000, pid_cortado).expect("M0");
            enf.reconciliar_dominio_pid(
                1000,
                pid_dominio,
                "/app",
                std::iter::once(ip).collect(),
                true,
            );
            enf.bloquear(1000, pid_dominio).expect("M0 + M2");
        }

        resincronizar_con(&ctx, |_| None);

        let guard = ctx.enforcer.lock().unwrap();
        let enf = guard.as_ref().unwrap();
        assert_eq!(enf.marcados(), 2, "los dos pids siguen cortados");
        assert_eq!(enf.dominio_marcados(), 1, "y el de dominio sigue enrolado");
        assert!(
            enf.motor().quitados.is_empty(),
            "no se bajó ningún corte: {:?}",
            enf.motor().quitados
        );
        assert!(
            enf.motor().quitados_ip.is_empty(),
            "no se quitó ninguna IP de dominio: {:?}",
            enf.motor().quitados_ip
        );
        assert!(
            enf.motor().desforzados.is_empty(),
            "no se desforzó a nadie: {:?}",
            enf.motor().desforzados
        );
    }

    /// #142: dos barridos sobre el mismo contexto no se pisan: mientras uno tiene
    /// tomada la foto, el otro no puede ni empezar la suya, porque el candado de
    /// barrido envuelve foto y aplicación. Determinista: la foto del primer
    /// barrido se bloquea en un canal que libera la prueba, y mientras tanto el
    /// candado tiene que estar tomado y la foto del segundo sin correr.
    #[test]
    fn dos_barridos_concurrentes_no_intercalan_foto_y_aplicacion() {
        use std::sync::mpsc;

        let ctx = ctx_con_falso(red_vacia());
        let orden: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let (entro_tx, entro_rx) = mpsc::channel::<()>();
        let (liberar_tx, liberar_rx) = mpsc::channel::<()>();

        let ctx1 = ctx.clone();
        let orden1 = Arc::clone(&orden);
        let hilo1 = std::thread::spawn(move || {
            resincronizar_con(&ctx1, |_| {
                orden1.lock().unwrap().push("foto1_inicio");
                entro_tx.send(()).unwrap();
                // Retenida hasta que la prueba la libere.
                liberar_rx.recv().unwrap();
                orden1.lock().unwrap().push("foto1_fin");
                Some((HashMap::new(), HashSet::new()))
            });
        });

        // El barrido 1 está dentro de su foto: tiene el candado.
        entro_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("el barrido 1 tenía que llegar a su foto");
        assert!(
            ctx.barrido.try_lock().is_err(),
            "mientras la foto 1 está en curso, el candado de barrido tiene que estar tomado"
        );

        let ctx2 = ctx.clone();
        let orden2 = Arc::clone(&orden);
        let hilo2 = std::thread::spawn(move || {
            resincronizar_con(&ctx2, |_| {
                orden2.lock().unwrap().push("foto2");
                Some((HashMap::new(), HashSet::new()))
            });
        });

        // El barrido 1 sigue reteniendo el candado: el 2 no pudo entrar.
        assert!(
            !orden.lock().unwrap().contains(&"foto2"),
            "el barrido 2 sacó su foto mientras el 1 tenía la suya a medias"
        );

        liberar_tx.send(()).unwrap();
        hilo1.join().unwrap();
        hilo2.join().unwrap();

        assert_eq!(
            *orden.lock().unwrap(),
            vec!["foto1_inicio", "foto1_fin", "foto2"],
            "las fotos tienen que correr una detrás de la otra"
        );
    }
}
