//! El lado userspace del cortafuegos por aplicación (M0 del issue #93).
//!
//! Carga el programa BPF commiteado (`vasak-firewall.bpf.o`, compilado desde el
//! crate `firewall-ebpf`), lo adjunta al cgroup v2 unificado raíz y ofrece una
//! API mínima para marcar y desmarcar un pid en el mapa `BLOCKED`. Mientras un
//! pid esté marcado, el programa BPF corta sus `connect()` (egreso, IPv4 e IPv6).
//!
//! # Qué hace y qué NO hace este módulo
//!
//! Hace *sólo* la infraestructura: cargar, adjuntar y escribir el mapa. **No**
//! decide a quién bloquear —eso es la capa de política, que llega en un PR
//! siguiente— ni sincroniza el mapa con los procesos vivos. Acá sólo vive la
//! mecánica de eBPF, aislada para poder razonarla y endurecerla por separado.
//!
//! # Alcance del bloqueo: sólo `connect()`
//!
//! El programa engancha `connect4`/`connect6`, así que corta el egreso que pasa
//! por `connect()` —TCP y UDP *conectado*—. Un proceso marcado todavía puede
//! mandar por UDP **no conectado** (`sendto`/`sendmsg` sin `connect()` previo,
//! como QUIC/HTTP3 sobre un socket no conectado): esos no pegan en este gancho.
//! Por eso no es un «kill-switch» total de red, sino un corte del egreso por
//! `connect()`. Cerrar esa vía es un hito posterior que suma
//! `cgroup/sendmsg4`/`sendmsg6` compartiendo este mismo veredicto y el mismo
//! mapa `BLOCKED`; hasta entonces el alcance es el de `connect()`.
//!
//! # Por qué se engancha en la raíz y filtra por pid
//!
//! Todas las aplicaciones comparten el cgroup de `vasak-desktop` (el lanzador
//! hace `spawn()` pelado, sin cgroup por app), así que el punto de enganche no
//! puede separarlas. La precisión por aplicación la da el **mapa por pid**, no el
//! cgroup: se engancha alto —la raíz unificada, una sola carga para todo el
//! equipo— y el programa ve a todos los procesos pero sólo corta los pids que el
//! daemon marcó. Por eso la clave lleva el uid (`(uid << 32 | pid)`): en la raíz
//! conviven los pids de todas las sesiones.
//!
//! # Falla cerrado y ruidoso
//!
//! Si no se puede cargar o adjuntar el programa, [`Firewall::load`] devuelve
//! `Err` con el motivo; no hay un camino silencioso en el que el daemon crea que
//! el cortafuegos está activo cuando no lo está. Quien lo llame decide qué hacer
//! con ese error (el cableado con la política, en el PR siguiente, define si el
//! arranque se aborta o se degrada con aviso).
//!
//! # Por qué un trait por delante de aya
//!
//! El motor eBPF real ([`MotorAya`]) es I/O privilegiado puro: cargar el objeto,
//! adjuntar los programas y escribir el mapa son syscalls `bpf()` que sólo salen
//! bien como root. Para poder probar la **lógica** —la derivación de la clave,
//! la clasificación del error de `unblock`, el flujo de adjuntar los dos
//! programas y los mensajes accionables— sin ser root, esa lógica vive en
//! [`Firewall`] sobre el trait [`MotorBpf`], y las pruebas la ejercitan con un
//! motor de mentira. El adapter sobre aya queda fino y sin más lógica que las
//! propias syscalls.

pub mod conexiones;
pub mod dns;
pub mod dominio;
pub mod enrolar;
pub mod mapa;
pub mod registro;
pub mod resolver;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::ErrorKind;

use aya::maps::{HashMap as BpfHashMap, MapError};
use aya::programs::{CgroupAttachMode, CgroupSockAddr};
use aya::sys::SyscallError;
use aya::Ebpf;

/// El cgroup v2 unificado raíz, ancestro de toda la sesión del usuario.
const CGROUP_RAIZ: &str = "/sys/fs/cgroup";

/// El nombre del mapa en el objeto BPF (el del `static` en `firewall-ebpf`).
/// Si se renombra allá y no acá, la carga falla en vez de escribir en silencio
/// un mapa que no existe.
const MAPA_BLOQUEADOS: &str = "BLOCKED";

/// El valor que el programa BPF interpreta como «denegar». Tiene que coincidir
/// con `DENY` del lado BPF; es un único byte para dejar lugar a más política sin
/// cambiar la forma del mapa.
const DENY: u8 = 1;

/// El tope de entradas del mapa `BLOCKED`. **Tiene que coincidir** con el
/// `with_max_entries` del programa BPF; una prueba lo ata a la fuente. Importa
/// para el fail-closed: un `insert` sobre el mapa lleno falla, y un corte que no
/// se aplica es un control de seguridad ausente, no un detalle.
const CAPACIDAD_BLOCKED: usize = 4096;

/// El nombre del mapa del bloqueo por dominio (M2), el del `static` en
/// `firewall-ebpf`. Igual que `BLOCKED`: si se renombra allá y no acá, escribirlo
/// falla en vez de hacerlo en silencio sobre un mapa que no existe.
const MAPA_DOMINIO: &str = "DOMAIN_BLOCKED";

/// El tope de entradas de `DOMAIN_BLOCKED`. **Tiene que coincidir** con el
/// `with_max_entries` del programa BPF; una prueba lo ata a la fuente. Importa
/// para el fail-closed, igual que [`CAPACIDAD_BLOCKED`].
const CAPACIDAD_DOMINIO: usize = 4096;

/// El nombre del mapa del marcador «pid bajo regla de dominio» (M2, PR-C), el del
/// `static` en `firewall-ebpf`. El daemon lo puebla con los pids de binarios con
/// alguna regla de dominio; el valor es el bitmask [`FORCE_DNS`]/[`FORCE_DOH`].
const MAPA_FORZAR: &str = "FORCE_RESOLVER";

/// El nombre del mapa de los resolvedores del sistema (M2, PR-C).
const MAPA_RESOLVEDORES: &str = "SYSTEM_RESOLVERS";

/// El nombre del mapa de las IPs DoH conocidas (M2, PR-C).
const MAPA_DOH: &str = "KNOWN_DOH";

/// El tope de `FORCE_RESOLVER`. **Tiene que coincidir** con el programa BPF.
/// Sólo lo lee la prueba de correspondencia; `not(test)` lo marca permitido.
#[cfg_attr(not(test), allow(dead_code))]
const CAPACIDAD_FORZAR: usize = 4096;

/// El tope de `SYSTEM_RESOLVERS`. **Tiene que coincidir** con el programa BPF.
#[cfg_attr(not(test), allow(dead_code))]
const CAPACIDAD_RESOLVEDORES: usize = 64;

/// El tope de `KNOWN_DOH`. **Tiene que coincidir** con el programa BPF.
#[cfg_attr(not(test), allow(dead_code))]
const CAPACIDAD_DOH: usize = 256;

/// Bits del valor de `FORCE_RESOLVER`. **Tienen que coincidir** con los del
/// programa BPF (`firewall-ebpf::FORCE_DNS`/`FORCE_DOH`); una prueba de
/// correspondencia los ata. `FORCE_DNS` fuerza la resolución por el resolvedor del
/// sistema (corta 53/853 a IPs que no lo son); `FORCE_DOH` corta el 443 a las IPs
/// DoH conocidas.
pub(crate) const FORCE_DNS: u8 = 1;
pub(crate) const FORCE_DOH: u8 = 2;

/// Los dos programas `cgroup/connect` que se adjuntan a la raíz, en orden.
const PROGRAMAS: [&str; 2] = ["connect4", "connect6"];

/// La clave de `DOMAIN_BLOCKED`: la misma clave de pid de `BLOCKED`
/// (`uid << 32 | pid`) más la IP de destino en 16 bytes (IPv4 en los primeros 4,
/// los 16 de IPv6). **`repr(C)` y byte a byte idéntica** a la del programa BPF
/// (`firewall-ebpf::DomainKey`): una prueba de correspondencia ata los dos lados.
/// `Pod` para que aya la escriba como clave cruda del mapa.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DomainKey {
    /// `uid << 32 | pid`, idéntica a la clave de `BLOCKED`.
    pid_key: u64,
    /// IP de destino en 16 bytes, mismo formato que `ConnectionEvent.dst`.
    ip: [u8; 16],
}

// SAFETY: `DomainKey` es `repr(C)`, `Copy` y sin punteros ni padding con
// significado: una secuencia de bytes cualquiera de su tamaño es un valor válido,
// que es lo que `aya::Pod` exige para usarla como clave cruda del mapa.
unsafe impl aya::Pod for DomainKey {}

/// Arma la clave de dominio. Acá —como [`clave`]— porque es el punto exacto donde
/// el daemon y el programa BPF se pueden desincronizar sin que nada avise.
fn clave_dominio(pid_key: u64, ip: [u8; 16]) -> DomainKey {
    DomainKey { pid_key, ip }
}

/// Una IP en 16 bytes como clave cruda de `SYSTEM_RESOLVERS`/`KNOWN_DOH` (M2,
/// PR-C). `repr(transparent)` sobre `[u8; 16]`: mismos 16 bytes que la clave
/// `[u8; 16]` que el programa BPF usa en esos mapas. aya no implementa `Pod` para
/// arreglos, así que hace falta este envoltorio para escribir el mapa.
#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
pub struct Ip16([u8; 16]);

// SAFETY: `repr(transparent)` sobre `[u8; 16]`, `Copy` y sin padding: cualquier
// secuencia de 16 bytes es válida, que es lo que `aya::Pod` exige.
unsafe impl aya::Pod for Ip16 {}

/// El motor eBPF visto por la lógica del cortafuegos: lo justo para adjuntar un
/// programa y marcar o desmarcar un pid en el mapa `BLOCKED`.
///
/// Existe como trait para separar la lógica de `Firewall` del I/O privilegiado
/// de aya: [`MotorAya`] lo implementa con syscalls reales (sólo corre como
/// root), y las pruebas lo implementan con un motor de mentira para ejercitar la
/// lógica sin privilegios.
pub trait MotorBpf {
    /// Carga y adjunta el programa `nombre` al cgroup raíz.
    fn adjuntar(&mut self, nombre: &str) -> Result<(), String>;

    /// Escribe `clave → valor` en el mapa `BLOCKED`.
    fn insertar(&mut self, clave: u64, valor: u8) -> Result<(), MapError>;

    /// Quita `clave` del mapa `BLOCKED`.
    fn quitar(&mut self, clave: u64) -> Result<(), MapError>;

    /// Marca la pareja `(clave de pid, IP) → DENY` en `DOMAIN_BLOCKED` (M2): a
    /// partir de ahora el programa corta el `connect()` de ese pid a esa IP.
    fn insertar_ip(&mut self, pid_key: u64, ip: [u8; 16]) -> Result<(), MapError>;

    /// Quita la pareja `(clave de pid, IP)` de `DOMAIN_BLOCKED`.
    fn quitar_ip(&mut self, pid_key: u64, ip: [u8; 16]) -> Result<(), MapError>;

    /// Marca `clave de pid → flags` en `FORCE_RESOLVER` (M2, PR-C): el pid queda
    /// bajo el forzado del resolvedor según el bitmask.
    fn marcar_forzado(&mut self, pid_key: u64, flags: u8) -> Result<(), MapError>;

    /// Quita `clave de pid` de `FORCE_RESOLVER`.
    fn quitar_forzado(&mut self, pid_key: u64) -> Result<(), MapError>;

    /// Agrega `ip` a `SYSTEM_RESOLVERS` (M2, PR-C): una IP que los pids forzados sí
    /// pueden usar para DNS/DoT.
    fn insertar_resolvedor(&mut self, ip: [u8; 16]) -> Result<(), MapError>;

    /// Quita `ip` de `SYSTEM_RESOLVERS` (dejó de ser resolvedor del sistema).
    fn quitar_resolvedor(&mut self, ip: [u8; 16]) -> Result<(), MapError>;

    /// Agrega `ip` a `KNOWN_DOH` (M2, PR-C): una IP DoH conocida que los pids
    /// forzados no pueden usar en el 443.
    fn insertar_doh(&mut self, ip: [u8; 16]) -> Result<(), MapError>;
}

/// El cortafuegos cargado: es dueño del motor eBPF y, a través de él, del
/// programa adjunto y su mapa. Mientras vive, los programas siguen adjuntos; al
/// soltarlo, se desadjuntan.
pub struct Firewall<M: MotorBpf = MotorAya> {
    motor: M,
}

impl Firewall<MotorAya> {
    /// Carga el objeto commiteado y adjunta `connect4`/`connect6` al cgroup raíz.
    ///
    /// El objeto se embebe en el binario con `include_bytes_aligned!`: no hay un
    /// `.o` que ubicar en runtime, coherente con el daemon de un solo binario, y
    /// el build estable no necesita nightly ni `bpf-linker` para producirlo.
    pub fn load() -> Result<Self, String> {
        Self::con_motor(MotorAya::cargar()?)
    }

    /// Toma el ring buffer `EVENTS` del cortafuegos para el mapa en vivo (M1).
    ///
    /// Se extrae del `Ebpf` (deja de estar en él), así que se llama **una vez**,
    /// justo después de cargar, antes de envolver el cortafuegos en el `Enforcer`.
    /// El mapa `BLOCKED` sigue en el `Ebpf` para las escrituras del enforcement;
    /// el ring buffer es independiente y se lo lleva el lector. `None` si el objeto
    /// no trae el ring (no debería: lo declara el mismo programa).
    pub fn tomar_eventos(&mut self) -> Option<aya::maps::RingBuf<aya::maps::MapData>> {
        self.motor.tomar_eventos()
    }
}

impl<M: MotorBpf> Firewall<M> {
    /// Adjunta los dos programas al cgroup raíz y envuelve el motor.
    ///
    /// El flujo compartido por el motor real y el de prueba: si adjuntar
    /// cualquiera de los dos falla, se devuelve el error y no queda un
    /// cortafuegos a medio adjuntar que se crea activo.
    fn con_motor(mut motor: M) -> Result<Self, String> {
        for nombre in PROGRAMAS {
            motor.adjuntar(nombre)?;
        }
        tracing::info!(
            "Cortafuegos por aplicación cargado y adjunto a {CGROUP_RAIZ} (connect4/connect6)"
        );
        Ok(Self { motor })
    }

    /// Marca un pid como bloqueado: a partir de ahora el programa corta sus
    /// `connect()`. Idempotente (reescribe la misma clave).
    pub fn block(&mut self, uid: u32, pid: u32) -> Result<(), String> {
        self.motor.insertar(clave(uid, pid), DENY).map_err(|e| {
            let base = format!(
                "no se pudo marcar el pid {pid} (uid {uid}): {}",
                con_causas(&e)
            );
            // Fail-closed explícito ante el mapa lleno: se nombra la causa para
            // que el llamador lo registre ruidoso en vez de creer que el corte
            // quedó aplicado. Ver [`Enforcer::bloquear`].
            if es_mapa_lleno(&e) {
                format!(
                    "{base}. El mapa BLOCKED está lleno (tope {CAPACIDAD_BLOCKED}): \
                     el corte de red de ese proceso NO se está aplicando"
                )
            } else {
                base
            }
        })
    }

    /// Desmarca un pid: sus `connect()` vuelven a pasar. No es error desmarcar uno
    /// que no estaba (el proceso pudo salir y ya haberse limpiado).
    pub fn unblock(&mut self, uid: u32, pid: u32) -> Result<(), String> {
        match self.motor.quitar(clave(uid, pid)) {
            Ok(()) => Ok(()),
            // Una clave ausente no es un fallo: desmarcar lo que ya no está es
            // llegar al mismo estado deseado. Ver [`es_clave_ausente`].
            Err(e) if es_clave_ausente(&e) => Ok(()),
            Err(e) => Err(format!(
                "no se pudo desmarcar el pid {pid} (uid {uid}): {}",
                con_causas(&e)
            )),
        }
    }

    /// Corta una IP para un pid por una regla de dominio (M2): mete
    /// `(pid_key, ip) → DENY` en `DOMAIN_BLOCKED`. Fail-closed: un mapa lleno da un
    /// error que lo nombra, para que el llamador lo registre ruidoso en vez de
    /// creer que el corte quedó aplicado.
    pub fn bloquear_ip(&mut self, pid_key: u64, ip: [u8; 16]) -> Result<(), String> {
        self.motor.insertar_ip(pid_key, ip).map_err(|e| {
            let base = format!(
                "no se pudo cortar la IP {} para la clave de pid {pid_key:#x} (dominio): {}",
                ip_texto(&ip),
                con_causas(&e)
            );
            if es_mapa_lleno(&e) {
                format!(
                    "{base}. El mapa DOMAIN_BLOCKED está lleno (tope {CAPACIDAD_DOMINIO}): \
                     el corte por dominio de esa IP NO se está aplicando"
                )
            } else {
                base
            }
        })
    }

    /// Descorta una IP de un pid. No es error quitar una que no estaba (el proceso
    /// pudo salir, o el TTL ya la bajó), igual que [`Self::unblock`].
    pub fn desbloquear_ip(&mut self, pid_key: u64, ip: [u8; 16]) -> Result<(), String> {
        match self.motor.quitar_ip(pid_key, ip) {
            Ok(()) => Ok(()),
            Err(e) if es_clave_ausente(&e) => Ok(()),
            Err(e) => Err(format!(
                "no se pudo descortar la IP {} para la clave de pid {pid_key:#x} (dominio): {}",
                ip_texto(&ip),
                con_causas(&e)
            )),
        }
    }

    /// Marca un pid en `FORCE_RESOLVER` con `flags` (M2, PR-C). Mejor esfuerzo con
    /// mensaje accionable: un fallo deja al pid sin forzar (DoH evadible), no rompe
    /// nada vivo, así que el llamador lo registra y sigue.
    pub fn forzar_pid(&mut self, pid_key: u64, flags: u8) -> Result<(), String> {
        self.motor.marcar_forzado(pid_key, flags).map_err(|e| {
            format!(
                "no se pudo marcar FORCE_RESOLVER para la clave de pid {pid_key:#x}: {}",
                con_causas(&e)
            )
        })
    }

    /// Quita un pid de `FORCE_RESOLVER`. Una clave ausente es éxito, igual que
    /// [`Self::unblock`].
    pub fn desforzar_pid(&mut self, pid_key: u64) -> Result<(), String> {
        match self.motor.quitar_forzado(pid_key) {
            Ok(()) => Ok(()),
            Err(e) if es_clave_ausente(&e) => Ok(()),
            Err(e) => Err(format!(
                "no se pudo quitar FORCE_RESOLVER de la clave de pid {pid_key:#x}: {}",
                con_causas(&e)
            )),
        }
    }

    /// Agrega una IP a `SYSTEM_RESOLVERS`. Idempotente.
    pub fn agregar_resolvedor(&mut self, ip: [u8; 16]) -> Result<(), String> {
        self.motor.insertar_resolvedor(ip).map_err(|e| {
            format!(
                "no se pudo agregar el resolvedor {}: {}",
                ip_texto(&ip),
                con_causas(&e)
            )
        })
    }

    /// Quita una IP de `SYSTEM_RESOLVERS`. Una clave ausente es éxito.
    pub fn quitar_resolvedor(&mut self, ip: [u8; 16]) -> Result<(), String> {
        match self.motor.quitar_resolvedor(ip) {
            Ok(()) => Ok(()),
            Err(e) if es_clave_ausente(&e) => Ok(()),
            Err(e) => Err(format!(
                "no se pudo quitar el resolvedor {}: {}",
                ip_texto(&ip),
                con_causas(&e)
            )),
        }
    }

    /// Agrega una IP a `KNOWN_DOH`. Idempotente.
    pub fn agregar_doh(&mut self, ip: [u8; 16]) -> Result<(), String> {
        self.motor.insertar_doh(ip).map_err(|e| {
            format!(
                "no se pudo agregar la IP DoH {}: {}",
                ip_texto(&ip),
                con_causas(&e)
            )
        })
    }
}

/// Texto legible de una IP en 16 bytes, para los mensajes de error: IPv4 si los
/// últimos 12 bytes son cero, IPv6 si no.
fn ip_texto(ip: &[u8; 16]) -> String {
    if ip[4..].iter().all(|&b| b == 0) {
        std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string()
    } else {
        std::net::Ipv6Addr::from(*ip).to_string()
    }
}

/// La identidad del proceso **en el momento en que se lo marcó** con el M0: su
/// ejecutable y su *starttime*. La guarda del barrido la usa para decidir si un pid
/// marcado y vivo **sigue** siendo el mismo proceso cortado, sin confiar en lo que
/// `/proc/PID` reporta ahora (que puede mentir).
#[derive(Clone, Debug, PartialEq, Eq)]
struct MarkedIdentity {
    /// El `/proc/PID/exe` canónico con que se marcó. El barrido lo consulta contra la
    /// política en vez de re-leer el exe actual —que miente: un ejecutable borrado en
    /// vivo deja el sufijo ` (deleted)`, uno renombrado apunta a otra ruta, y un líder
    /// multihilo zombie no tiene exe legible— y así no baja el M0 de un proceso vivo
    /// que debía seguir cortado sólo porque su exe dejó de resolver (#154).
    exe: String,
    /// El *starttime* del proceso: el campo 22 de `/proc/PID/stat`, en ticks desde el
    /// arranque del sistema. Es constante durante toda la vida del proceso y **único
    /// por encarnación**: dos procesos distintos que reusan el mismo pid tienen
    /// starttimes distintos. La guarda exige que el starttime vivo coincida con éste
    /// antes de conservar el corte: si el kernel recicló el pid para otro proceso (con
    /// un Exit perdido en el medio), el starttime vivo difiere y el corte **no** se
    /// conserva, de modo que el barrido vuelve a su auto-curado y no deja a un proceso
    /// inocente sin red (#154 F2). Un `exec` **conserva** el starttime (es la misma
    /// tarea), así que éste no distingue un `exec` perdido hacia un binario no cortado:
    /// ese es un límite conocido, documentado en la guarda.
    start_time: u64,
}

/// El cortafuegos más la contabilidad de **qué pids tenemos marcados**, con qué
/// uid. Es la capa que la política maneja; `Firewall` es sólo el mapa.
///
/// # Por qué hace falta recordar el uid de cada pid marcado
///
/// La clave del mapa es `(uid << 32 | pid)`, así que para desmarcar un pid hay
/// que saber con qué uid se marcó. Cuando un proceso **sale**, su `/proc/<pid>`
/// ya no está y el aviso de salida del conector no trae el uid: sin esta tabla
/// no se podría limpiar su entrada, y un pid reciclado heredaría un corte que no
/// le corresponde. Por eso `bloquear` anota `pid → uid` y `limpiar` lo usa.
///
/// # Fail-closed
///
/// `bloquear` **no** anota el pid como marcado si la escritura del mapa falla
/// (mapa lleno, u otro): no se finge que el corte está aplicado cuando no lo
/// está. El error se devuelve para que el llamador lo registre ruidoso.
///
/// Genérico sobre [`MotorBpf`] por lo mismo que `Firewall`: la contabilidad y la
/// reconciliación se prueban sin root con el motor de mentira.
pub struct Enforcer<M: MotorBpf = MotorAya> {
    firewall: Firewall<M>,
    /// `pid → uid` de los que tenemos marcados con el kill-switch de M0.
    marcados: HashMap<u32, u32>,
    /// `pid → identidad con que se lo marcó` ([`MarkedIdentity`]: exe + starttime),
    /// espejo de `marcados` por clave. Es lo que la guarda del barrido consulta para
    /// decidir si un pid marcado y vivo **sigue** cortado sin confiar en lo que
    /// `/proc/PID` reporta ahora. Se mantiene en lockstep con `marcados`: lo escribe
    /// [`Self::block_with_identity`] y lo borra [`Self::bajar_kill_switch_m0`].
    marked_identities: HashMap<u32, MarkedIdentity>,
    /// Las claves M0 `(uid, pid)` cuyo borrado del mapa BPF **falló de verdad** (no
    /// el ENOENT de clave ausente, que es éxito), o que quedaron **huérfanas** al
    /// re-bloquearse el pid bajo otro uid. Se reintenta su borrado en cada
    /// [`Self::reconciliar`] hasta que tenga éxito.
    ///
    /// # Por qué una tabla aparte de `marcados`
    ///
    /// `marcados` es `pid → uid` (un uid por pid): guarda el **corte deseado** de
    /// cada pid vivo. Pero una limpieza fallida es una clave de un pid que ya
    /// debería estar libre, y su identidad es `(uid, pid)` **completa**. Si se
    /// dejara sólo en `marcados`, un re-bloqueo del mismo pid bajo otro uid
    /// —`bloquear` sobrescribe `marcados[pid]`— borraría el único rastro del uid
    /// viejo y su clave BPF quedaría cortando para siempre, sin reintento (#148).
    /// Guardarla acá, por identidad completa, la hace inmune a ese reciclaje.
    ///
    /// Fail-closed: mientras una clave siga acá su pid queda cortado de más (sólo
    /// niega `connect()` si vuelven a coincidir ese uid y ese pid juntos), nunca de
    /// menos.
    limpiezas_pendientes: BTreeSet<(u32, u32)>,
    /// Las identidades M0 `(uid, pid)` que se quisieron **cortar** pero cuya
    /// escritura en el mapa BPF **falló** (mapa lleno u otro error duro; el éxito
    /// deja la marca en `marcados`). Es un corte **deseado** que no se pudo aplicar,
    /// distinto de una limpieza pendiente —que es una clave a **borrar**—.
    ///
    /// # Por qué una tabla aparte de `limpiezas_pendientes`
    ///
    /// El reintento periódico tiene que saber en qué sentido reintentar cada
    /// pendiente: una limpieza se **borra**, un corte fallido se **re-escribe**.
    /// Mezclarlas obliga a adivinar, y adivinar mal abre la red: tratar un corte
    /// deseado como limpieza borraría su clave (fail-open); tratar una huérfana como
    /// corte re-cortaría a un ajeno. Separadas, el reintento de cada tabla va en un
    /// solo sentido y ninguno puede abrir la red (ver
    /// [`Self::reintentar_pendientes_m0`]). Además conserva el seguimiento de una
    /// huérfana previa cuyo re-corte falló, que si no se perdería (#155).
    ///
    /// Fail-closed: mientras una identidad siga acá se la re-corta, nunca se la deja
    /// pasar. [`Self::reconciliar`] la saca —y borra su clave— cuando deja de ser
    /// deseada.
    ///
    /// Lleva la identidad ([`MarkedIdentity`]: exe + starttime) con que se intentó el
    /// corte, igual que [`Self::marked_identities`]. El reintento la usa para re-marcar
    /// con la identidad real en vez de un placeholder vacío, y el barrido por evento la
    /// usa para no descartar el corte de un proceso **vivo** cuyo exe ANOTADO la
    /// política todavía corta pero cuyo `/proc/PID/exe` dejó de resolver (ilegible,
    /// borrado o renombrado): sin la identidad, ese corte deseado se perdería al tratar
    /// la entrada como obsoleta —fail-open— (#158, hallazgo de CodeRabbit en #162).
    cortes_fallidos: BTreeMap<(u32, u32), MarkedIdentity>,
    /// Los pids enrolados por una regla de dominio (M2) y las IPs que les tenemos
    /// cortadas ahora mismo en `DOMAIN_BLOCKED`. Es el espejo en userspace del
    /// mapa BPF: hace falta para quitar las entradas al salir el pid (su `/proc`
    /// ya no está) y para diferenciar qué agregar y qué quitar al reconciliar.
    dominio: HashMap<u32, DomPid>,
    /// Lo que hay ahora en `SYSTEM_RESOLVERS` (M2, PR-C), para diffear al
    /// refrescar `/etc/resolv.conf` sin tener que vaciar el mapa BPF.
    resolvedores: HashSet<[u8; 16]>,
    /// Si el bit [`FORCE_DNS`] va activo en los pids forzados: `true` cuando se
    /// pudieron determinar los resolvedores del sistema. **Fail hacia no-romper:**
    /// arranca en `false` (hasta leer `resolv.conf` no se fuerza 53/853, para no
    /// cortar todo el DNS de una app con regla).
    forzar_dns: bool,
}

/// Un pid enrolado por regla de dominio: con qué uid y ejecutable, y las IPs que
/// le tenemos cortadas. El ejecutable se guarda para reconciliar por binario
/// cuando el snoop ata una IP nueva a un dominio que ese binario bloquea.
struct DomPid {
    uid: u32,
    binary: String,
    ips: HashSet<[u8; 16]>,
}

impl<M: MotorBpf> Enforcer<M> {
    pub fn nuevo(firewall: Firewall<M>) -> Self {
        Self {
            firewall,
            marcados: HashMap::new(),
            marked_identities: HashMap::new(),
            limpiezas_pendientes: BTreeSet::new(),
            cortes_fallidos: BTreeMap::new(),
            dominio: HashMap::new(),
            resolvedores: HashSet::new(),
            forzar_dns: false,
        }
    }

    /// El bitmask de `FORCE_RESOLVER` que corresponde ahora: `FORCE_DOH` siempre
    /// (lista estática y segura) y `FORCE_DNS` sólo si se pudieron determinar los
    /// resolvedores del sistema.
    fn flags_forzar(&self) -> u8 {
        FORCE_DOH | if self.forzar_dns { FORCE_DNS } else { 0 }
    }

    /// Marca `(uid, pid)` y lo anota como vivo. Idempotente. Fail-closed.
    ///
    /// Esta identidad pasa a ser un corte **deseado**, así que si estaba anotada
    /// como limpieza pendiente deja de estarlo ya mismo, antes del `block`: una
    /// identidad deseada nunca queda en [`Self::limpiezas_pendientes`], de donde el
    /// reintento acotado borraría su clave (fail-open).
    ///
    /// Si la escritura del mapa **falla**, no se finge que está cortado —`marcados`
    /// no se toca— y se devuelve el error, pero la identidad se anota en
    /// [`Self::cortes_fallidos`]: es un corte deseado que no se pudo aplicar. Así el
    /// reintento periódico vuelve a intentar el `block` —nunca la descorta— y, si
    /// `clave(uid, pid)` ya estaba de una huérfana previa, no se pierde su
    /// seguimiento (#148/#155). Al tener éxito el `block`, la identidad sale de las
    /// dos tablas de pendientes: deja de ser un corte fallido, y una anotación de
    /// limpieza que hubiera quedado está obsoleta.
    ///
    /// Si el pid ya estaba marcado con **otro** uid —el kernel lo recicló para un
    /// proceso de otro usuario—, la clave BPF del uid viejo queda huérfana: este
    /// `marcados[pid]` la pisa y nadie más la reclamaría. Se anota en
    /// [`Self::limpiezas_pendientes`] para que [`Self::reconciliar`] reintente su
    /// borrado (#148).
    ///
    /// Atajo que marca con identidad **desconocida** (exe `""`, arranque `0`): lo usan
    /// las pruebas y los caminos que no tienen la identidad a mano —el reintento
    /// periódico [`Self::reintentar_pendientes_m0`]—. Una identidad vacía no valida
    /// contra la política ni contra ningún starttime vivo, así que la guarda de
    /// conservación de #154 nunca la toma: ese pid se re-clasifica por su exe real en
    /// el próximo barrido que lo vea deseado (que además refresca su identidad). El
    /// barrido de producción enrola con [`Self::block_with_identity`], que anota la identidad
    /// real para poder decidir después si el pid **sigue** cortado (#154).
    ///
    /// Sobrescribe la identidad anotada con el placeholder vacío: su único llamador de
    /// producción, [`Self::reintentar_pendientes_m0`], sólo lo invoca sobre un pid que
    /// **no** está marcado (`!marcados.contains_key(pid)`), de modo que no hay una
    /// identidad buena que pisar. Las pruebas que marcan directo con él aceptan esa
    /// identidad vacía a propósito.
    pub fn bloquear(&mut self, uid: u32, pid: u32) -> Result<(), String> {
        self.block_with_identity(uid, pid, "", 0)
    }

    /// Igual que [`Self::bloquear`], pero anota la identidad (`exe` + `arranque`, el
    /// starttime) con que se marca el pid en [`Self::marked_identities`], para que el
    /// barrido pueda juzgar si su programa sigue cortado aunque su `/proc/PID/exe`
    /// actual sea ilegible, esté borrado o renombrado, y detectar un reciclaje del pid
    /// por el starttime (#154). La identidad se anota sólo si el `block` tiene éxito,
    /// en lockstep con `marcados`.
    pub(crate) fn block_with_identity(
        &mut self,
        uid: u32,
        pid: u32,
        exe: &str,
        start_time: u64,
    ) -> Result<(), String> {
        self.limpiezas_pendientes.remove(&(uid, pid));
        if let Err(e) = self.firewall.block(uid, pid) {
            // Se guarda la identidad con que se intentó el corte (no sólo `(uid, pid)`):
            // el reintento re-marca con ella en vez de un placeholder vacío, y el
            // barrido por evento la usa para no descartar un corte deseado vivo cuyo
            // exe dejó de resolver (#158).
            self.cortes_fallidos.insert(
                (uid, pid),
                MarkedIdentity {
                    exe: exe.to_owned(),
                    start_time,
                },
            );
            return Err(e);
        }
        self.cortes_fallidos.remove(&(uid, pid));
        // El corte deseado de este pid pasa a ser `uid`: cualquier corte fallido
        // suyo bajo OTRO uid quedó obsoleto. Se mueve a borrar, no se re-bloquea,
        // para no pisar este marcador (fail-open por reciclaje, ver el helper).
        self.anotar_cortes_obsoletos(pid, Some(uid));
        self.marked_identities.insert(
            pid,
            MarkedIdentity {
                exe: exe.to_owned(),
                start_time,
            },
        );
        if let Some(uid_viejo) = self.marcados.insert(pid, uid) {
            if uid_viejo != uid {
                self.limpiezas_pendientes.insert((uid_viejo, pid));
            }
        }
        Ok(())
    }

    /// Mueve a [`Self::limpiezas_pendientes`] —a **borrar**— los cortes fallidos de
    /// `pid` que ya no son de su identidad **vigente** (`None` = ninguna: el pid
    /// salió). Ya no son el corte de ese pid, pero su clave BPF puede seguir de una
    /// huérfana previa, así que se borran, no se descartan (`unblock` trata la clave
    /// ausente como éxito).
    ///
    /// # Por qué no dejarlos en `cortes_fallidos`
    ///
    /// Un corte fallido se **re-bloquea** en el reintento periódico. Si el pid se
    /// recicló para otro proceso y éste ya tiene su corte deseado en `marcados`,
    /// re-bloquear la identidad **vieja** pisaría `marcados[pid]` y mandaría la clave
    /// del proceso **nuevo** a `limpiezas_pendientes`, que el próximo barrido
    /// borraría: la red del proceso nuevo quedaría abierta pese a la política
    /// (fail-open, hallazgo de CodeRabbit en #155). Al cambiar la identidad de un pid
    /// —en [`Self::limpiar`] al salir, y tras un `bloquear` exitoso— sus cortes
    /// fallidos viejos se pasan a borrar.
    fn anotar_cortes_obsoletos(&mut self, pid: u32, vigente: Option<u32>) {
        let obsoletos: Vec<(u32, u32)> = self
            .cortes_fallidos
            .keys()
            .copied()
            .filter(|&(uid, p)| p == pid && Some(uid) != vigente)
            .collect();
        for clave_obsoleta in obsoletos {
            self.cortes_fallidos.remove(&clave_obsoleta);
            self.limpiezas_pendientes.insert(clave_obsoleta);
        }
    }

    /// Limpieza de **salida** de un pid **que nosotros marcamos**: al recibir su
    /// evento `Exit`, o cuando el barrido lo encuentra como sobrante **muerto o
    /// reciclado** (ver [`Self::reconciliar`]). No hace nada si no lo teníamos
    /// marcado. Usa el uid anotado, que es la única forma de reconstruir la clave
    /// una vez que el proceso ya no está.
    ///
    /// Limpia **las dos** capas: el kill-switch de M0 (`BLOCKED`) y, si el pid
    /// estaba enrolado por una regla de dominio, sus IPs cortadas en
    /// `DOMAIN_BLOCKED`. Un pid reciclado heredaría un corte ajeno si no se
    /// limpiaran, así que se quitan las dos al salir.
    ///
    /// Para bajar **sólo** el corte total M0 de un pid que sigue **vivo** —cuando
    /// se le apaga el switch de red pero su regla de dominio sigue vigente— va
    /// [`Self::desmarcar_kill_switch`]: limpiar las dos capas ahí dejaría al pid
    /// sin su bloqueo de dominio pese a que la regla no cambió (#150).
    pub fn limpiar(&mut self, pid: u32) -> Result<(), String> {
        // El pid sale: ningún uid es ya su corte deseado, así que sus cortes
        // fallidos (si los hubiera) quedan obsoletos y se pasan a borrar, para que
        // un reciclaje posterior del pid no los re-bloquee sobre otro proceso
        // (fail-open, ver `anotar_cortes_obsoletos`). Esto es correcto SÓLO cuando
        // consta que el pid salió —el evento `Exit`— o que su política cambió —un
        // `exec` hacia un binario no cortado—: en ambos el corte deseado realmente
        // dejó de existir. El barrido NO tiene esa certeza (un pid vivo puede
        // haberse caído de la foto porque su exe dejó de resolver), así que usa
        // [`Self::limpiar_capas`], que no drena, y deja la tabla al loop guardado de
        // `cortes_fallidos` de [`Self::reconcile_with`] (#162).
        self.anotar_cortes_obsoletos(pid, None);
        self.limpiar_capas(pid)
    }

    /// Baja las dos capas de corte de un pid —el dominio M2 (IPs + forzado del
    /// resolvedor) y el kill-switch M0— **sin** drenar sus cortes deseados fallidos
    /// ([`Self::cortes_fallidos`]). Es el cuerpo que comparten [`Self::limpiar`] (que
    /// antes drena, para el evento `Exit`/`exec`) y el loop de **sobrantes** de
    /// [`Self::reconcile_with`].
    ///
    /// # Por qué el barrido no drena acá (#162)
    ///
    /// Un sobrante del barrido es un pid marcado/enrolado que no está en `deseados`.
    /// Que falte de la foto NO prueba que su corte deseado se haya ido: su
    /// `/proc/PID/exe` pudo dejar de resolver —ilegible (zombie), borrado o
    /// renombrado— y así caerse de ella aunque el proceso siga vivo y la política lo
    /// siga cortando (el caso de evasión por borrado del exe de #154). Si ese pid
    /// cargaba un corte fallido con la identidad VIVA (su `block` no entró por mapa
    /// lleno) y además quedó un marcador STALE suyo bajo otro uid, drenar acá —como
    /// hace `limpiar` vía `anotar_cortes_obsoletos(pid, None)`— borraría ese corte
    /// deseado del proceso vivo denegado antes de que el loop de `cortes_fallidos` lo
    /// evalúe: y como `unblock` de una clave ausente cuenta como éxito, se perdería
    /// para siempre (fail-open, hallazgo de CodeRabbit en #162). El loop de
    /// `cortes_fallidos` de `reconcile_with` ya juzga cada entrada con la guarda de
    /// vivo-denegado (liveness fresca + reciclaje por starttime + exe anotado
    /// `still_cut`), así que es la única autoridad sobre esa tabla en el barrido:
    /// conserva la del proceso vivo y drena la del muerto, reciclado o liberado.
    fn limpiar_capas(&mut self, pid: u32) -> Result<(), String> {
        if let Some(dom) = self.dominio.remove(&pid) {
            let pid_key = clave(dom.uid, pid);
            for ip in dom.ips {
                // Mejor esfuerzo: el proceso ya salió, así que una IP que no se
                // pueda quitar no bloquea nada vivo; se registra y se sigue.
                if let Err(e) = self.firewall.desbloquear_ip(pid_key, ip) {
                    tracing::warn!("Cortafuegos (dominio): al limpiar el pid {pid}: {e}");
                }
            }
            // Y el marcador del forzado del resolvedor (M2, PR-C), igual mejor
            // esfuerzo: el pid ya salió, una clave colgada no corta nada vivo.
            if let Err(e) = self.firewall.desforzar_pid(pid_key) {
                tracing::warn!("Cortafuegos (forzar resolvedor): al limpiar el pid {pid}: {e}");
            }
        }
        self.bajar_kill_switch_m0(pid)
    }

    /// Baja la clave M0 `(uid, pid)` del pid marcado y lleva la contabilidad de
    /// reintentos. Es el núcleo M0 que comparten [`Self::limpiar`] y
    /// [`Self::desmarcar_kill_switch`].
    ///
    /// Sólo saca el pid de `marcados` cuando el `unblock` tiene éxito. El ENOENT de
    /// «la clave no estaba» ya lo trata `unblock` como éxito (ver
    /// [`es_clave_ausente`]), así que acá un `Err` es un fallo real del borrado del
    /// mapa BPF: el pid sigue cortado de verdad. Ante ese fallo deja el pid
    /// **marcado** —que un barrido posterior ([`Self::reconciliar`]) lo reintente
    /// como sobrante, #146— y además anota la clave por identidad completa en
    /// [`Self::limpiezas_pendientes`], para que el reintento sobreviva a que el pid
    /// se re-bloquee bajo otro uid (#148). Ante éxito la saca de las dos tablas.
    /// Fail-closed: ante la duda, el pid queda cortado.
    fn bajar_kill_switch_m0(&mut self, pid: u32) -> Result<(), String> {
        if let Some(&uid) = self.marcados.get(&pid) {
            if let Err(e) = self.firewall.unblock(uid, pid) {
                self.limpiezas_pendientes.insert((uid, pid));
                return Err(e);
            }
            self.marcados.remove(&pid);
            self.marked_identities.remove(&pid);
            self.limpiezas_pendientes.remove(&(uid, pid));
        }
        Ok(())
    }

    /// Baja **sólo** el kill-switch de M0 de un pid, sin tocar su enrolado de
    /// dominio (M2). Es la mitad M0 de [`Self::limpiar`], para el camino del
    /// barrido cuando un pid **vivo** deja el conjunto de corte total pero su
    /// regla de dominio sigue vigente (#150): llamar `limpiar` ahí le quitaría
    /// también el bloqueo de dominio y el forzado del resolvedor, dejándolo sin
    /// esa capa pese a que la regla no cambió. Su entrada en `self.dominio` queda
    /// intacta; la maquinaria de dominio (snoop/TTL/exec) la sigue manteniendo.
    ///
    /// Conserva el reintento de #146 igual que `limpiar`: si el borrado del mapa
    /// BPF falla de verdad, el pid queda marcado para que el próximo barrido lo
    /// reintente (fail-closed), en vez de darlo por descortado. El reintento se
    /// lleva por identidad completa en [`Self::limpiezas_pendientes`] (#148), igual
    /// que en `limpiar`, vía el núcleo M0 compartido.
    fn desmarcar_kill_switch(&mut self, pid: u32) -> Result<(), String> {
        self.bajar_kill_switch_m0(pid)
    }

    /// Lleva el bloqueo por dominio de un pid al día. `tiene_reglas` dice si su
    /// binario tiene **alguna** regla de dominio ahora; `deseadas`, las IPs que
    /// debería cortar (vacío si todavía nadie resolvió esos dominios).
    ///
    /// # Por qué `tiene_reglas` aparte de `deseadas`
    ///
    /// Un pid de un binario con regla se **enrola** (queda anotado) aunque todavía
    /// no haya IPs que cortar: si no, el empujón del snoop
    /// ([`Self::reconciliar_dominio_binario`]) —que sólo alcanza a los pids
    /// enrolados— nunca llegaría a él, y la regla no cortaría nada. Así que con
    /// `tiene_reglas` el pid queda enrolado con IPs vacías; sin reglas, se limpia y
    /// sale del enrolado.
    ///
    /// Fail-closed: una IP deseada que no se pudo escribir **no** queda anotada
    /// como aplicada —no se finge un corte que no está— y el error sube; se
    /// reintenta en el próximo reconcile. Una IP que no se pudo quitar se deja
    /// anotada para reintentar quitarla.
    ///
    /// Devuelve los errores sin cortar, como [`Self::reconciliar`].
    pub fn reconciliar_dominio_pid(
        &mut self,
        uid: u32,
        pid: u32,
        binary: &str,
        deseadas: HashSet<[u8; 16]>,
        tiene_reglas: bool,
    ) -> Vec<String> {
        let mut errores = Vec::new();

        // Binario sin reglas: nada que enrolar. Si estaba enrolado, se limpia
        // entero (la regla se borró), quitando sus IPs del mapa.
        if !tiene_reglas {
            if let Some(dom) = self.dominio.remove(&pid) {
                let pid_key = clave(dom.uid, pid);
                for ip in dom.ips {
                    if let Err(e) = self.firewall.desbloquear_ip(pid_key, ip) {
                        errores.push(e);
                    }
                }
                // Y el marcador del forzado del resolvedor: el binario ya no tiene
                // regla, así que el pid deja de estar forzado.
                if let Err(e) = self.firewall.desforzar_pid(pid_key) {
                    errores.push(e);
                }
            }
            return errores;
        }

        // Primera vez que se enrola este pid: marcar `FORCE_RESOLVER`. En los
        // reconciles siguientes el flag no cambia por pid (sólo globalmente, y eso
        // lo re-estampa `actualizar_resolvedores`), así que no se reescribe.
        let recien_enrolado = !self.dominio.contains_key(&pid);

        let actuales = self
            .dominio
            .get(&pid)
            .map(|d| d.ips.clone())
            .unwrap_or_default();
        let pid_key = clave(uid, pid);
        let mut aplicadas = actuales.clone();
        for &ip in deseadas.difference(&actuales) {
            match self.firewall.bloquear_ip(pid_key, ip) {
                Ok(()) => {
                    aplicadas.insert(ip);
                }
                Err(e) => errores.push(e),
            }
        }
        for &ip in actuales.difference(&deseadas) {
            match self.firewall.desbloquear_ip(pid_key, ip) {
                Ok(()) => {
                    aplicadas.remove(&ip);
                }
                Err(e) => errores.push(e),
            }
        }

        // Queda enrolado aunque `aplicadas` esté vacío: el binario tiene reglas, y
        // el pid tiene que estar enrolado para que el empujón del snoop lo alcance.
        self.dominio.insert(
            pid,
            DomPid {
                uid,
                binary: binary.to_string(),
                ips: aplicadas,
            },
        );
        // Al enrolarlo por primera vez, se lo marca en `FORCE_RESOLVER` (M2, PR-C):
        // desde ya se le fuerza el resolvedor del sistema. Mejor esfuerzo —un fallo
        // deja al pid sin forzar (DoH evadible), no rompe nada—, así que el error
        // se junta y sube, como las IPs.
        if recien_enrolado {
            let flags = self.flags_forzar();
            if let Err(e) = self.firewall.forzar_pid(clave(uid, pid), flags) {
                errores.push(e);
            }
        }
        errores
    }

    /// Reconcilia **todos** los pids vivos enrolados de un `(uid, binary)` contra
    /// `deseadas`. Es lo que corre cuando el snoop de DNS ata una IP nueva a un
    /// dominio que ese binario bloquea: cada pid enrolado del binario toma el
    /// conjunto de IPs al día. `tiene_reglas` se pasa tal cual a cada pid.
    pub fn reconciliar_dominio_binario(
        &mut self,
        uid: u32,
        binary: &str,
        deseadas: HashSet<[u8; 16]>,
        tiene_reglas: bool,
    ) -> Vec<String> {
        let pids: Vec<u32> = self
            .dominio
            .iter()
            .filter(|(_, d)| d.uid == uid && d.binary == binary)
            .map(|(pid, _)| *pid)
            .collect();
        let mut errores = Vec::new();
        for pid in pids {
            errores.extend(self.reconciliar_dominio_pid(
                uid,
                pid,
                binary,
                deseadas.clone(),
                tiene_reglas,
            ));
        }
        errores
    }

    /// Los pares `(uid, binary)` distintos que tienen pids enrolados por dominio
    /// ahora mismo. El barrido periódico de TTL los recorre para recalcular sus
    /// IPs deseadas y bajar las vencidas.
    pub fn pares_dominio(&self) -> Vec<(u32, String)> {
        let mut pares: Vec<(u32, String)> = self
            .dominio
            .values()
            .map(|d| (d.uid, d.binary.clone()))
            .collect();
        pares.sort();
        pares.dedup();
        pares
    }

    /// Puebla `KNOWN_DOH` con la lista estática de IPs DoH conocidas (M2, PR-C).
    /// Se corre una vez al arrancar; la lista no cambia en runtime. Mejor esfuerzo:
    /// una IP que no entre se junta y sube, el resto se escribe igual.
    pub fn poblar_doh(&mut self, ips: &HashSet<[u8; 16]>) -> Vec<String> {
        let mut errores = Vec::new();
        for &ip in ips {
            if let Err(e) = self.firewall.agregar_doh(ip) {
                errores.push(e);
            }
        }
        errores
    }

    /// Lleva `SYSTEM_RESOLVERS` a `nuevos` (diff contra lo que ya estaba) y fija el
    /// bit global `FORCE_DNS` a `forzar_dns`, re-estampando los pids forzados si
    /// cambió (M2, PR-C). Lo corre el refresco de `/etc/resolv.conf` al arrancar y
    /// en el barrido periódico.
    ///
    /// **Fail hacia no-romper:** `forzar_dns` llega en `false` cuando no se pudieron
    /// determinar los resolvedores; entonces los pids forzados quedan con sólo
    /// `FORCE_DOH` y el 53/853 no se corta, para no tumbar el DNS de la app.
    ///
    /// Devuelve los errores sin cortar, como [`Self::reconciliar`].
    pub fn actualizar_resolvedores(
        &mut self,
        nuevos: HashSet<[u8; 16]>,
        forzar_dns: bool,
    ) -> Vec<String> {
        let mut errores = Vec::new();
        let agregar: Vec<[u8; 16]> = nuevos.difference(&self.resolvedores).copied().collect();
        for ip in agregar {
            match self.firewall.agregar_resolvedor(ip) {
                Ok(()) => {
                    self.resolvedores.insert(ip);
                }
                Err(e) => errores.push(e),
            }
        }
        let sobrantes: Vec<[u8; 16]> = self.resolvedores.difference(&nuevos).copied().collect();
        for ip in sobrantes {
            match self.firewall.quitar_resolvedor(ip) {
                Ok(()) => {
                    self.resolvedores.remove(&ip);
                }
                Err(e) => errores.push(e),
            }
        }

        // Si el bit global cambió, re-estampar los pids ya forzados con el nuevo
        // bitmask: los que estaban sólo con DoH ganan/pierden el forzado de 53/853.
        if forzar_dns != self.forzar_dns {
            self.forzar_dns = forzar_dns;
            let flags = self.flags_forzar();
            let pids: Vec<(u32, u32)> = self.dominio.iter().map(|(&pid, d)| (pid, d.uid)).collect();
            for (pid, uid) in pids {
                if let Err(e) = self.firewall.forzar_pid(clave(uid, pid), flags) {
                    errores.push(e);
                }
            }
        }
        errores
    }

    /// Lleva lo marcado a coincidir con `deseados` (`pid → uid` que deberían
    /// estar cortados): marca los que faltan y limpia los que sobran. Es el
    /// barrido inicial de `/proc` al arrancar (nada marcado aún → marca todos) y
    /// la resincronización cuando el usuario cambia el switch de una app.
    ///
    /// `vivos` (los pids con entrada `/proc/PID`, de la misma foto) dice qué pids
    /// siguen vivos. Sirve para tratar a un sobrante que sigue vivo —sólo perdió el
    /// corte total, su regla de dominio sigue vigente— distinto de uno muerto: al
    /// primero se le conserva el bloqueo de dominio, al segundo se lo limpia entero
    /// (#150). Se mira sólo la **liveness**, no la identidad (uid/ejecutable): un
    /// proceso vivo cuyo ejecutable se volvió ilegible (líder multihilo zombie) o
    /// cambió de ruta (renombrado/borrado) no debe perder su dominio por eso —sería
    /// un fail-open—. El costo asumido es que un pid muerto y reciclado por otro
    /// proceso antes de que el barrido lo reapee queda sobre-restringido
    /// (fail-closed) hasta su evento exec, que re-reconcilia su dominio. Ver el loop
    /// de sobrantes.
    ///
    /// El barrido considera sobrantes no sólo a los pids con corte total
    /// (`marcados`) sino también a los enrolados por dominio (`dominio`): así un
    /// pid de dominio que murió sin su evento Exit no deja colgado su bloqueo M2,
    /// que ningún otro candidato del barrido alcanzaría una vez que perdió su
    /// marcador de corte total.
    ///
    /// Devuelve los errores que hubo, sin cortar: un pid que no se pudo marcar no
    /// debe impedir marcar los demás. El llamador los registra ruidoso.
    pub fn reconciliar(
        &mut self,
        deseados: &HashMap<u32, u32>,
        vivos: &HashSet<u32>,
    ) -> Vec<String> {
        // Camino sin identidad anotada ni política para re-consultar (pruebas y
        // llamadores que no recuerdan el ejecutable de cada pid): `still_cut`
        // responde `false`, así que la guarda de conservación de #154 nunca se activa
        // y el comportamiento es el de antes —un sobrante marcado siempre baja su
        // corte—. El barrido de producción usa [`Self::reconcile_with`] con la
        // identidad de la foto y la política viva.
        let deseados: HashMap<u32, (u32, String, u64)> = deseados
            .iter()
            .map(|(&pid, &uid)| (pid, (uid, String::new(), 0)))
            .collect();
        // El camino de pruebas confía en la foto: un pid está «vivo» si la foto lo
        // trae en `vivos`, o si es un deseado (en la foto se lo vio vivo y cortado).
        // Así el loop de deseados marca sin gatear por liveness —como antes de #152—
        // y el de sobrantes usa `vivos`, reproduciendo el comportamiento anterior. El
        // `start_time_of` da `None` (sin starttime vivo): la guarda nunca llega a la
        // comprobación de reciclaje porque `still_cut` ya la corta. El barrido de
        // producción pasa un `vive` y un `start_time_of` que consultan `/proc` fresco.
        let vive = |pid: u32| vivos.contains(&pid) || deseados.contains_key(&pid);
        self.reconcile_with(&deseados, vive, |_| None, |_, _| false)
    }

    /// Igual que [`Self::reconciliar`], pero cada entrada de `deseados` trae el
    /// **ejecutable** con que se marca el pid, y recibe `still_cut`, que dice si
    /// un `(uid, exe)` sigue cortado por la política **ahora mismo**. Con eso, un pid
    /// marcado y **vivo** cuyo exe anotado sigue cortado **conserva** su corte total
    /// (y su dominio) aunque su `/proc/PID/exe` actual sea ilegible (zombie), esté
    /// borrado (` (deleted)`) o renombrado: no poder re-clasificar el exe actual no
    /// prueba que la política lo soltó, y bajarle el M0 ahí sería un fail-open
    /// (#154). Si el exe anotado **ya no** está cortado (el usuario apagó el switch
    /// del programa), cae al camino normal y el corte baja.
    ///
    /// La liveness no viene de la foto sino de `vive`, que el barrido de producción
    /// resuelve **fresco** (existencia de `/proc/PID`) bajo el candado del enforcer.
    /// Como durante el reconcile ningún handler interleava (el candado ya está
    /// tomado) pero `self.marcados` sí refleja lo que los handlers aplicaron, releer
    /// la liveness por pid cierra la carrera entre la foto del barrido y los eventos
    /// de proceso: un pid que salió tras la foto no se re-marca (clave colgada), y uno
    /// que un handler marcó tras la foto no se descorta (#152). Las pruebas pasan un
    /// `vive` que confía en la foto, reproduciendo el comportamiento anterior.
    ///
    /// `start_time_of` da el *starttime* vivo de un pid (campo 22 de `/proc/PID/stat`),
    /// o `None` si no se puede leer. La guarda de conservación de #154 sólo **rechaza**
    /// conservar un corte cuando `start_time_of` **prueba** un reciclaje —devuelve un
    /// starttime legible y **distinto** al anotado—; si no se puede leer, conserva
    /// (fail-closed: no poder leerlo no prueba que sea otro proceso). Así un pid
    /// reciclado tras un Exit perdido deja de conservar el corte del dueño viejo y el
    /// barrido vuelve a su auto-curado, sin descortar a un proceso vivo legítimo cuyo
    /// exe simplemente se volvió ilegible (#154 F2).
    pub(crate) fn reconcile_with<V, A, S>(
        &mut self,
        deseados: &HashMap<u32, (u32, String, u64)>,
        vive: V,
        start_time_of: A,
        still_cut: S,
    ) -> Vec<String>
    where
        V: Fn(u32) -> bool,
        A: Fn(u32) -> Option<u64>,
        S: Fn(u32, &str) -> bool,
    {
        let mut errores = Vec::new();
        for (&pid, (uid, exe, start_time)) in deseados {
            let uid = *uid;
            let start_time = *start_time;
            // La foto quedó vieja para este pid si su starttime vivo es legible y
            // DISTINTO al anotado en ella: el kernel recicló el (uid, pid) después de
            // tomarla. No se actúa sobre esa entrada con datos de una encarnación
            // muerta —ni se re-marca (re-cortaría a un proceso inocente reciclado), ni
            // se refresca la identidad (pisaría la que un handler acaba de anotar para
            // el pid vivo, y la guarda de sobrantes, al ver el starttime vivo distinto
            // del anotado-viejo, le bajaría un corte válido: fail-open)—. La limpieza
            // pendiente sí se drena igual (es la del (uid, pid) viejo; dejarla haría
            // que el reintento desbloquee al proceso nuevo). Un `exec` conserva el
            // starttime, así que esto no cubre el `exec` perdido: ese es el límite
            // documentado en la guarda de sobrantes.
            let foto_obsoleta =
                start_time != 0 && matches!(start_time_of(pid), Some(vivo) if vivo != start_time);
            // Re-bloqueamos si el pid no está marcado, o si lo está pero con OTRO
            // uid. El uid importa porque desde que `limpiar` conserva el marcador
            // cuando el borrado del mapa falla de verdad, un pid puede quedar
            // marcado con el uid viejo de un proceso que ya salió. Si el kernel
            // recicla ese pid para un proceso de otro uid y el usuario pide
            // cortarlo, un chequeo sólo por pid saltearía el corte —la clave BPF
            // marcada es la del uid viejo, que no alcanza al proceso nuevo— y la
            // red quedaría abierta pese a lo pedido (fail-open). `bloquear`
            // escribe la clave del uid nuevo y actualiza el marcador.
            if self.marcados.get(&pid) != Some(&uid) {
                // #152: no re-marcar un pid que ya salió entre la foto y esta
                // aplicación. La foto lo vio deseado, pero si su evento `Exit` lo
                // limpió entretanto, re-marcarlo dejaría una clave M0 colgada que
                // podría cortarle la red a otro proceso que recicle el (uid, pid). Se
                // relee la liveness fresca; si salió, se saltea (su Exit ya limpió).
                // Y si la foto quedó vieja por un reciclaje, tampoco: re-marcaría al
                // proceso nuevo con la identidad del muerto.
                if foto_obsoleta || !vive(pid) {
                    continue;
                }
                if let Err(e) = self.block_with_identity(uid, pid, exe, start_time) {
                    errores.push(e);
                }
            } else {
                // Ya está marcado por esta misma identidad: el corte deseado está en
                // pie. Si quedó una limpieza pendiente de esta identidad —su
                // `unblock` falló de verdad y después el usuario volvió a cortar el
                // mismo pid/uid—, está obsoleta: la clave está presente a propósito.
                // Se saca acá (como lo hace `bloquear` cuando sí re-bloquea), para
                // que no quede reintentándose sin fin un barrido que ya no hace falta
                // (#148). Fail-closed: la clave sigue cortando; sólo se deja de
                // reintentar su borrado.
                self.limpiezas_pendientes.remove(&(uid, pid));
                // #154 — refrescar la identidad anotada con la de la foto (dato fresco y
                // verdadero). El reintento periódico pudo marcar este pid con identidad
                // vacía (exe `""`, arranque `0`) al re-aplicar un corte cuyo `block`
                // inicial falló; sin refrescar, ese vacío quedaría pegado y la guarda de
                // sobrantes no lo reconocería si el pid cae después en el escenario de
                // exe ilegible, bajándole el M0. Sólo se entra acá con el pid vivo y
                // deseado bajo el mismo uid, así que la identidad de la foto es la suya.
                // Sólo con exe no vacío, para no pisar una anotación buena con el
                // placeholder de pruebas, y sólo si la foto no quedó vieja (si el pid
                // se recicló, `foto_obsoleta` evita pisar la identidad fresca).
                if !exe.is_empty() && !foto_obsoleta {
                    // Si la foto no pudo leer el starttime (`0`) pero ya había uno bueno
                    // anotado, se conserva el viejo: degradarlo a `0` apagaría la
                    // detección de reciclaje para ese pid.
                    let start_time = if start_time != 0 {
                        start_time
                    } else {
                        self.marked_identities.get(&pid).map_or(0, |i| i.start_time)
                    };
                    self.marked_identities.insert(
                        pid,
                        MarkedIdentity {
                            exe: exe.clone(),
                            start_time,
                        },
                    );
                }
            }
        }
        // Candidatos a limpiar: los pids con corte total M0 (`marcados`) y también
        // los enrolados por dominio M2 (`dominio`), menos los que siguen en
        // `deseados`. Incluir los de dominio es lo que permite reapear el M2 de un
        // pid de dominio que murió sin que llegara su evento Exit: si no, al
        // bajarle el corte total se lo saca de `marcados` y su enrolado de dominio
        // quedaría fuera de todo candidato del barrido, colgado —y con el pid
        // reciclado, cortándole la red a un proceso ajeno— hasta su próximo
        // exec/exit (#150, hallazgo de CodeRabbit). Se deduplica con un conjunto:
        // un pid puede estar en las dos tablas.
        let sobrantes: BTreeSet<u32> = self
            .marcados
            .keys()
            .chain(self.dominio.keys())
            .copied()
            .filter(|pid| !deseados.contains_key(pid))
            .collect();
        for pid in sobrantes {
            // #154 — fail-closed: un pid vivo cuyo PROGRAMA anotado sigue cortado por
            // la política conserva su corte total (y su dominio) aunque su ejecutable
            // ACTUAL no se pueda clasificar —ilegible (zombie), borrado (` (deleted)`)
            // o renombrado—, porque se juzga por el exe ANOTADO (`marked_identities`), no
            // por el que `/proc` reporta ahora (que puede mentir y hacerlo caer de
            // `deseados`). Si ese exe ya no está cortado —el usuario apagó el switch—,
            // `still_cut` da `false` y cae al camino normal, que baja el M0. La
            // liveness es fresca (`vive`), no la foto, así que también conserva el M0 de
            // un pid que un handler marcó/forkeó después de la foto (#152). Simétrico a
            // la conservación de dominio de #150.
            //
            // Pero NO conserva si se PRUEBA un reciclaje: cuando `start_time_of` da un
            // starttime vivo legible y DISTINTO al anotado, la identidad anotada es de
            // un proceso que ya salió (con su Exit perdido) y el kernel reusó el pid; se
            // deja caer al camino normal, que baja el corte del dueño viejo (auto-curado
            // restaurado) y no deja sin red al proceso nuevo inocente. Fail-closed: sólo
            // se rechaza conservar con prueba positiva; un starttime ilegible o
            // desconocido conserva. Límite conocido: un `exec` CONSERVA el starttime, así
            // que un `exec` perdido hacia un binario no cortado mantiene el corte del
            // binario viejo hasta el próximo evento de ese pid —inherente a no confiar en
            // el exe actual para cerrar #154—.
            if vive(pid) {
                if let (Some(&uid), Some(ident)) =
                    (self.marcados.get(&pid), self.marked_identities.get(&pid))
                {
                    // `arranque == 0` es «starttime desconocido» (el placeholder del
                    // reintento periódico, o un `/proc/PID/stat` ilegible al marcar):
                    // nunca prueba reciclaje, así que no se rechaza conservar por él.
                    let recycled = ident.start_time != 0
                        && matches!(start_time_of(pid), Some(vivo) if vivo != ident.start_time);
                    if !recycled && still_cut(uid, &ident.exe) {
                        // La clave está presente a propósito: se drena cualquier
                        // limpieza pendiente obsoleta de esta identidad (igual que el
                        // `else` del loop de deseados) y se conserva TODO.
                        self.limpiezas_pendientes.remove(&(uid, pid));
                        continue;
                    }
                }
            }
            // Un candidato con enrolado de dominio que sigue VIVO (tiene entrada
            // `/proc/PID`) sólo perdió el corte total M0, o nunca lo tuvo: su regla
            // de dominio sigue vigente, así que se le baja únicamente el kill-switch
            // y se le conserva el bloqueo M2 (#150) —si no estaba marcado,
            // `desmarcar_kill_switch` no hace nada—. Si salió (no hay `/proc/PID`),
            // se limpia entero —las dos capas—, como en la salida del proceso. Se
            // mira sólo la liveness, NO la identidad (uid/ejecutable): un proceso
            // vivo cuyo ejecutable se volvió ilegible (líder multihilo zombie) o
            // cambió de ruta (renombrado/borrado) perdería su dominio estando vivo
            // si se comparara el ejecutable (fail-open). El costo es que un pid
            // reciclado mientras tanto conserva un dominio ajeno (fail-closed) hasta
            // su exec. Un candidato sin enrolado de dominio (sólo marcado) no tiene
            // M2 que conservar, así que `limpiar_capas` y `desmarcar_kill_switch`
            // hacen lo mismo y se usa `limpiar_capas`.
            //
            // Las dos variantes bajan las capas SIN drenar `cortes_fallidos`: en el
            // barrido, esa tabla la gobierna sólo el loop guardado de más abajo, que
            // conserva el corte fallido de un proceso vivo denegado aunque se haya
            // caído de la foto (#162). `limpiar` —que sí drena— es del evento
            // `Exit`/`exec`, donde consta que el corte deseado se fue.
            let conservar_m2 = self.dominio.contains_key(&pid) && vive(pid);
            let resultado = if conservar_m2 {
                self.desmarcar_kill_switch(pid)
            } else {
                self.limpiar_capas(pid)
            };
            if let Err(e) = resultado {
                errores.push(e);
            }
        }

        // Reintentar las limpiezas M0 pendientes: claves `(uid, pid)` cuyo borrado
        // falló de verdad, o que quedaron huérfanas al re-bloquearse el pid bajo
        // otro uid (#148). El loop de sobrantes de arriba sólo alcanza las que
        // `marcados` todavía apunta por su identidad actual; éstas son las que ese
        // loop no puede reclamar.
        let pendientes: Vec<(u32, u32)> = self.limpiezas_pendientes.iter().copied().collect();
        for (uid, pid) in pendientes {
            // Si `marcados` todavía apunta a esta misma identidad, el loop de
            // sobrantes ya la reintentó vía `limpiar`/`desmarcar_kill_switch` (que
            // la sacan de pendientes al tener éxito): no la tocamos de nuevo acá,
            // para no reintentar dos veces ni duplicar el error.
            if self.marcados.get(&pid) == Some(&uid) {
                continue;
            }
            // Una identidad DESEADA nunca llega acá: `bloquear` la saca de pendientes
            // apenas se intenta cortarla —éxito o fallo del mapa— (ver `bloquear`), y
            // el loop de deseados de arriba la drena también cuando ya estaba marcada.
            // Así, si sigue en pendientes y `marcados` no la reclama, es una huérfana
            // de verdad: su pid está libre o re-bloqueado bajo otro uid. Reintentamos
            // borrar su clave BPF por identidad completa. Al tener éxito (ENOENT
            // incluido) se saca; si falla, se deja para el próximo barrido
            // (fail-closed).
            self.reintentar_unblock_huerfana(uid, pid, &mut errores);
        }

        // Cortes deseados cuyo `block` falló (#148/#155). El loop de deseados de
        // arriba ya reintentó el `block` de los que SIGUEN deseados (vía `bloquear`,
        // que los saca de `cortes_fallidos` al tener éxito). Los que quedan y ya no
        // son deseados son identidades que dejaron de ser el corte de su pid: si
        // `clave(uid, pid)` quedó de una huérfana previa, se borra. Fail-closed: al
        // tener éxito se saca, si falla se deja para el próximo barrido.
        let fallidos = self.cortes_fallidos_snapshot();
        for ((uid, pid), ident) in fallidos {
            if deseados.get(&pid).map(|(u, _, _)| *u) == Some(uid) {
                continue;
            }
            // #158 — fail-closed: NO descartar el corte fallido de un proceso que
            // SIGUE VIVO y cuyo exe ANOTADO la política todavía corta. Que no esté en
            // `deseados` no prueba que se lo haya liberado: su `/proc/PID/exe` pudo
            // dejar de resolver —ilegible (zombie), borrado (` (deleted)`) o
            // renombrado— y así caerse de la foto aunque la política lo siga cortando.
            // Descartarlo acá borraría su seguimiento y, como `unblock` de una clave
            // ausente cuenta como éxito (el `block` nunca entró), el corte deseado de
            // un proceso vivo denegado se perdería para siempre (fail-open, hallazgo de
            // CodeRabbit en #162). Se juzga por el exe ANOTADO —igual que la guarda de
            // sobrantes de #154— con la liveness fresca y la detección de reciclaje por
            // starttime: un pid muerto, reciclado, o cuyo exe anotado dejó de estar
            // cortado (el usuario apagó el switch) SÍ se drena. `arranque == 0` nunca
            // prueba reciclaje (placeholder de un reintento viejo): conserva.
            let reciclado = ident.start_time != 0
                && matches!(start_time_of(pid), Some(vivo) if vivo != ident.start_time);
            if vive(pid) && !reciclado && still_cut(uid, &ident.exe) {
                continue;
            }
            // La guarda ya rechazó esta identidad (muerta, reciclada o liberada por la
            // política): su clave BPF debe BORRARSE, no volver a aplicarse. Si el
            // borrado falla con un error REAL —la clave ausente cuenta como éxito,
            // porque el `block` nunca entró—, se mueve a `limpiezas_pendientes` (la
            // cola de SÓLO borrado) y se la saca de `cortes_fallidos`. Dejarla acá
            // haría que el reintento acotado la RE-BLOQUEE, aplicando una denegación
            // obsoleta sobre un proceso que la política ya liberó (over-block, hallazgo
            // de CodeRabbit en #162). Es la dirección de reintento que
            // `limpiar`→`anotar_cortes_obsoletos` conservaba antes de partir `limpiar`.
            match self.firewall.unblock(uid, pid) {
                Ok(()) => {
                    self.cortes_fallidos.remove(&(uid, pid));
                }
                Err(e) => {
                    self.cortes_fallidos.remove(&(uid, pid));
                    self.limpiezas_pendientes.insert((uid, pid));
                    errores.push(e);
                }
            }
        }
        errores
    }

    /// Foto de los cortes deseados fallidos ([`Self::cortes_fallidos`]) como `Vec`,
    /// para recorrerlos mientras el loop muta la tabla por dentro. La comparten
    /// [`Self::reconcile_with`] y [`Self::reintentar_pendientes_m0`].
    fn cortes_fallidos_snapshot(&self) -> Vec<((u32, u32), MarkedIdentity)> {
        self.cortes_fallidos
            .iter()
            .map(|(&k, v)| (k, v.clone()))
            .collect()
    }

    /// Reintenta borrar la clave BPF de una limpieza M0 huérfana `(uid, pid)` —su
    /// pid está libre o re-bloqueado bajo otro uid—. Al tener éxito (ENOENT
    /// incluido) la saca de pendientes; si falla, la deja para el próximo barrido
    /// (fail-closed). La comparten [`Self::reconcile_with`] y
    /// [`Self::reintentar_pendientes_m0`].
    fn reintentar_unblock_huerfana(&mut self, uid: u32, pid: u32, errores: &mut Vec<String>) {
        match self.firewall.unblock(uid, pid) {
            Ok(()) => {
                self.limpiezas_pendientes.remove(&(uid, pid));
            }
            Err(e) => errores.push(e),
        }
    }

    /// Si hay trabajo M0 pendiente de reintento: limpiezas por **borrar**
    /// ([`Self::limpiezas_pendientes`]) o cortes deseados cuyo `block` **falló**
    /// ([`Self::cortes_fallidos`]). El barrido periódico la consulta para reintentar
    /// sólo cuando hace falta (#148).
    pub fn hay_pendientes_m0(&self) -> bool {
        !self.limpiezas_pendientes.is_empty() || !self.cortes_fallidos.is_empty()
    }

    /// Si quedan cortes deseados cuyo `block` **falló** ([`Self::cortes_fallidos`]).
    /// El barrido periódico la consulta **después** de correr
    /// [`Self::reintentar_pendientes_m0`]: si todavía hay entradas, son las que el
    /// reintento acotado **difiere** por ambiguas —varias identidades del mismo pid,
    /// o un corte activo bajo otra identidad— porque sin `deseados` no puede elegir
    /// la viva. Un `resincronizar` completo, que sí tiene `deseados`, las re-aplica
    /// con la identidad correcta cuando el mapa BPF se recupera, sin esperar un
    /// evento de reconcile (#158). Las limpiezas pendientes no entran acá: el
    /// reintento acotado las resuelve sola, sin necesidad de barrer `/proc`.
    pub fn hay_cortes_fallidos(&self) -> bool {
        !self.cortes_fallidos.is_empty()
    }

    /// Reintenta **sólo** el trabajo M0 pendiente —sin reconstruir el conjunto
    /// deseado ni barrer `/proc`—: borra las limpiezas pendientes y re-aplica los
    /// cortes deseados cuyo `block` había fallado. Es el camino que corre el barrido
    /// periódico (#148 parte 2).
    ///
    /// # Por qué un camino acotado y no `resincronizar`
    ///
    /// Un `resincronizar` completo saca una foto de `/proc`, re-deriva `deseados`
    /// contra la política y llama a [`Self::reconciliar`], que **limpia los
    /// sobrantes**. Un proceso M0 cortado que borra su propio ejecutable mientras
    /// corre deja `/proc/PID/exe` con el sufijo ` (deleted)`; su identidad deja de
    /// resolver contra la política, se cae de `deseados` y el reconcile le bajaría el
    /// corte vivo (fail-open). Eso ya pasa en un resync disparado por el usuario,
    /// pero disparar un resync completo desde el loop periódico por una pendiente
    /// **cualquiera** lo volvería alcanzable sin cambio de política (hallazgo de
    /// CodeRabbit en #155). Por eso el reintento periódico toca **únicamente** las
    /// identidades ya anotadas: nunca mira otros pids, así que no puede descortar a
    /// un proceso ajeno.
    ///
    /// # Dos tablas, dos sentidos, ninguno puede abrir la red
    ///
    /// - [`Self::limpiezas_pendientes`] son claves a **borrar** (huérfanas o
    ///   `unblock` fallido). Una identidad deseada nunca está acá —`bloquear` la
    ///   saca al intentar cortarla, éxito o fallo del mapa—, así que borrarlas no
    ///   descorta nada vivo. Una cuya identidad `marcados` todavía reclama es una
    ///   limpieza de salida cuyo `unblock` había fallado (#146): se reintenta por
    ///   [`Self::bajar_kill_switch_m0`], que borra la clave y el marcador al tener
    ///   éxito y la deja anotada si vuelve a fallar —el corte baja recién cuando el
    ///   mapa lo acepta, en vez de esperar al próximo `reconciliar`—.
    /// - [`Self::cortes_fallidos`] son cortes **deseados** que el mapa no aceptó: se
    ///   re-`bloquea`n. Un `block` sólo **agrega** un DENY, nunca lo quita, así que
    ///   este reintento no puede abrir la red de nadie. Si al re-bloquear la
    ///   identidad ya está marcada por ese mismo uid, la anotación quedó obsoleta y
    ///   se saca. Una identidad que dejó de ser deseada se re-cortaría acá de más
    ///   (fail-closed) hasta que el `resincronizar` dirigido por evento la limpie
    ///   —tiene `deseados`—; en la práctica sólo quedan así los pids ya muertos, y
    ///   re-cortar un pid muerto no corta nada.
    ///
    /// Devuelve los errores sin cortar, como [`Self::reconciliar`].
    pub fn reintentar_pendientes_m0(&mut self) -> Vec<String> {
        let mut errores = Vec::new();
        let pendientes: Vec<(u32, u32)> = self.limpiezas_pendientes.iter().copied().collect();
        for (uid, pid) in pendientes {
            if self.marcados.get(&pid) == Some(&uid) {
                // Es una limpieza de salida cuyo `unblock` falló de verdad y que
                // conserva su marcador (#146): se reintenta el borrado por el núcleo
                // M0 compartido, que saca clave y marcador al tener éxito y la deja
                // anotada si vuelve a fallar. Dejarla caer acá sin reintentar
                // mantendría el corte vivo hasta el próximo `reconciliar` (#148).
                if let Err(e) = self.bajar_kill_switch_m0(pid) {
                    errores.push(e);
                }
                continue;
            }
            self.reintentar_unblock_huerfana(uid, pid, &mut errores);
        }
        let fallidos = self.cortes_fallidos_snapshot();
        for ((uid, pid), ident) in fallidos {
            // Re-bloquear una identidad de este mismo pid pudo mover a
            // `limpiezas_pendientes` sus cortes fallidos obsoletos (ver
            // `anotar_cortes_obsoletos`): si ya no está acá, se procesa en su tabla,
            // no se re-bloquea desde el snapshot viejo.
            if !self.cortes_fallidos.contains_key(&(uid, pid)) {
                continue;
            }
            if self.marcados.get(&pid) == Some(&uid) {
                self.cortes_fallidos.remove(&(uid, pid));
                continue;
            }
            // Sin `deseados`, el reintento no puede resolver cuál identidad de un pid
            // es la viva. Sólo re-bloquea un corte fallido inequívoco: el único de su
            // pid y sin otro corte marcado que pisar. Si el pid ya tiene un corte
            // activo bajo otra identidad, o junta varias entradas (dos `block`
            // fallidos tras reciclar el pid), re-bloquear acá pisaría el corte vivo o
            // descartaría la hermana deseada (vía `anotar_cortes_obsoletos`, que al
            // re-bloquear la de menor uid manda la otra a borrar). Esos quedan para
            // `reconciliar`, que sí tiene `deseados` para elegir la identidad correcta
            // y drenar las obsoletas.
            let entradas_del_pid = self.cortes_fallidos.keys().filter(|e| e.1 == pid).count();
            if self.marcados.contains_key(&pid) || entradas_del_pid > 1 {
                continue;
            }
            // Re-marca con la identidad REAL con que se intentó el corte (guardada en
            // `cortes_fallidos`), no con un placeholder vacío: así, si este pid cae
            // después en el escenario de exe ilegible, la guarda de conservación de
            // sobrantes (#154) lo reconoce por su exe anotado y no le baja el M0
            // (fail-open, hallazgo de CodeRabbit en #162). El `exe` vacío sólo queda
            // para un reintento sin identidad (p.ej. una huérfana de pruebas).
            if let Err(e) = self.block_with_identity(uid, pid, &ident.exe, ident.start_time) {
                errores.push(e);
            }
        }
        errores
    }

    /// Cuántos pids hay marcados ahora mismo. Para las pruebas y el diagnóstico.
    #[cfg(test)]
    pub fn marcados(&self) -> usize {
        self.marcados.len()
    }

    /// La identidad anotada de un pid marcado (`exe`, `arranque`). Para las pruebas.
    #[cfg(test)]
    pub fn marked_identity_of(&self, pid: u32) -> Option<(String, u64)> {
        self.marked_identities
            .get(&pid)
            .map(|i| (i.exe.clone(), i.start_time))
    }

    /// Cuántas limpiezas M0 quedan pendientes de reintento. Para las pruebas.
    #[cfg(test)]
    pub fn limpiezas_pendientes(&self) -> usize {
        self.limpiezas_pendientes.len()
    }

    /// Cuántos cortes M0 deseados quedan con el `block` fallido. Para las pruebas.
    #[cfg(test)]
    pub fn cortes_fallidos(&self) -> usize {
        self.cortes_fallidos.len()
    }
}

/// La clave del mapa: `(uid << 32 | pid)`. **Tiene que ser idéntica** a la que
/// calcula el programa BPF; está acá como función con prueba propia porque es el
/// punto exacto donde los dos lados se pueden desincronizar sin que nada avise.
fn clave(uid: u32, pid: u32) -> u64 {
    ((uid as u64) << 32) | (pid as u64)
}

/// Si un error de `quitar` es «la clave no estaba» —el caso que `unblock` trata
/// como éxito—.
///
/// En aya 0.14, `HashMap::remove` de una clave inexistente **no** devuelve
/// `MapError::KeyNotFound`: `remove` llama `bpf_map_delete_elem`, que con el
/// kernel contestando `ENOENT` se envuelve en
/// `MapError::SyscallError { io_error }` con `io_error` de clase `NotFound`. Un
/// `match` que sólo mirara `KeyNotFound` daría `Err` al desmarcar un pid ausente,
/// que es justo lo que `unblock` promete que no pasa. Se cubren las dos formas:
/// el `SyscallError`/`NotFound` que aya 0.14 produce de verdad, y `KeyNotFound`
/// por si una versión futura vuelve a él.
fn es_clave_ausente(error: &MapError) -> bool {
    match error {
        MapError::KeyNotFound => true,
        MapError::SyscallError(SyscallError { io_error, .. }) => {
            io_error.kind() == ErrorKind::NotFound
        }
        _ => false,
    }
}

/// Si un error de `insertar` es «el mapa está lleno» —el caso que obliga el
/// fail-closed de `block`—.
///
/// Un `BPF_MAP_TYPE_HASH` lleno hace que `bpf_map_update_elem` conteste `E2BIG`
/// (y algunos kernels `ENOSPC`), que aya envuelve en
/// `MapError::SyscallError { io_error }`. Se reconocen las dos para no tratar un
/// mapa lleno como un error cualquiera: cuando lo es, el corte no se aplicó.
fn es_mapa_lleno(error: &MapError) -> bool {
    match error {
        MapError::SyscallError(SyscallError { io_error, .. }) => {
            matches!(
                io_error.raw_os_error(),
                Some(libc::E2BIG) | Some(libc::ENOSPC)
            )
        }
        _ => false,
    }
}

/// Traduce un fallo de carga del objeto a algo accionable.
///
/// El modo más probable en producción es `EPERM` al llamar `bpf()`: la unidad
/// instala `SystemCallFilter=@system-service`, que **no** incluye `bpf`, así que
/// sin sumar `SystemCallFilter=bpf` la carga falla acá. Se nombra el síntoma
/// para que no se diagnostique como «kernel sin BPF».
/// La cadena de causas de un error, no sólo su `Display`. Aya oculta el errno en
/// el `Display` de `SyscallError`, y al diagnosticar por qué no cargó o no
/// escribió el cortafuegos el errno (EPERM, ENOENT…) es justo lo que hace falta.
fn con_causas(error: &dyn std::error::Error) -> String {
    let mut texto = error.to_string();
    let mut causa = error.source();
    while let Some(c) = causa {
        texto.push_str(&format!(": {c}"));
        causa = c.source();
    }
    texto
}

fn describir_carga(error: &str) -> String {
    format!(
        "no se pudo cargar el programa BPF del cortafuegos: {error}. \
         Si es EPERM, revisá que la unidad tenga «SystemCallFilter=bpf» además de \
         «@system-service», y que el proceso conserve CAP_BPF y CAP_NET_ADMIN"
    )
}

/// Traduce un fallo de `accion` («cargar» o «adjuntar») de un programa a algo
/// accionable.
fn describir_adjunto(nombre: &str, accion: &str, error: &str) -> String {
    format!(
        "no se pudo {accion} «{nombre}» en {CGROUP_RAIZ}: {error}. \
         Adjuntar cgroup/connect pide CAP_NET_ADMIN y un kernel con CONFIG_CGROUP_BPF"
    )
}

/// El motor real: dueño del programa BPF cargado, adjunta al cgroup y escribe el
/// mapa con syscalls `bpf()`.
///
/// Es el adapter fino sobre aya: I/O privilegiado puro que sólo sale bien como
/// root, sin más lógica que las propias syscalls. La lógica que se puede razonar
/// y probar sin privilegios vive en [`Firewall`] sobre [`MotorBpf`].
pub struct MotorAya {
    ebpf: Ebpf,
}

impl MotorAya {
    /// Carga el objeto commiteado en el kernel. No adjunta nada todavía: eso lo
    /// hace [`Firewall::con_motor`] a través de [`MotorBpf::adjuntar`].
    fn cargar() -> Result<Self, String> {
        // `include_bytes_aligned!` garantiza el alineamiento que el cargador de
        // aya exige; `include_bytes!` a secas puede quedar desalineado y fallar.
        let objeto = aya::include_bytes_aligned!("vasak-firewall.bpf.o");
        let ebpf = Ebpf::load(objeto).map_err(|e| describir_carga(&con_causas(&e)))?;
        Ok(Self { ebpf })
    }

    /// El mapa `BLOCKED` como vista escribible. Se toma por operación y no se
    /// guarda: `aya::maps::HashMap` toma prestado el `MapData` del `Ebpf`, y
    /// retenerlo chocaría con el préstamo mutable que necesita cada escritura.
    fn mapa(&mut self) -> Result<BpfHashMap<&mut aya::maps::MapData, u64, u8>, MapError> {
        let mapa = self
            .ebpf
            .map_mut(MAPA_BLOQUEADOS)
            .ok_or_else(|| MapError::InvalidName {
                name: MAPA_BLOQUEADOS.to_string(),
            })?;
        BpfHashMap::try_from(mapa)
    }

    /// El mapa `DOMAIN_BLOCKED` como vista escribible, tomado por operación por lo
    /// mismo que [`Self::mapa`]: el préstamo del `MapData` del `Ebpf` no se puede
    /// retener entre escrituras.
    fn mapa_dominio(
        &mut self,
    ) -> Result<BpfHashMap<&mut aya::maps::MapData, DomainKey, u8>, MapError> {
        let mapa = self
            .ebpf
            .map_mut(MAPA_DOMINIO)
            .ok_or_else(|| MapError::InvalidName {
                name: MAPA_DOMINIO.to_string(),
            })?;
        BpfHashMap::try_from(mapa)
    }

    /// El mapa `FORCE_RESOLVER` como vista escribible (M2, PR-C), tomado por
    /// operación por lo mismo que [`Self::mapa`].
    fn mapa_forzar(&mut self) -> Result<BpfHashMap<&mut aya::maps::MapData, u64, u8>, MapError> {
        let mapa = self
            .ebpf
            .map_mut(MAPA_FORZAR)
            .ok_or_else(|| MapError::InvalidName {
                name: MAPA_FORZAR.to_string(),
            })?;
        BpfHashMap::try_from(mapa)
    }

    /// El mapa `SYSTEM_RESOLVERS` como vista escribible (M2, PR-C). La clave es
    /// [`Ip16`] (16 bytes), tomada por operación igual que las demás.
    fn mapa_resolvedores(
        &mut self,
    ) -> Result<BpfHashMap<&mut aya::maps::MapData, Ip16, u8>, MapError> {
        let mapa = self
            .ebpf
            .map_mut(MAPA_RESOLVEDORES)
            .ok_or_else(|| MapError::InvalidName {
                name: MAPA_RESOLVEDORES.to_string(),
            })?;
        BpfHashMap::try_from(mapa)
    }

    /// El mapa `KNOWN_DOH` como vista escribible (M2, PR-C), con clave [`Ip16`].
    fn mapa_doh(&mut self) -> Result<BpfHashMap<&mut aya::maps::MapData, Ip16, u8>, MapError> {
        let mapa = self
            .ebpf
            .map_mut(MAPA_DOH)
            .ok_or_else(|| MapError::InvalidName {
                name: MAPA_DOH.to_string(),
            })?;
        BpfHashMap::try_from(mapa)
    }

    /// Extrae el ring buffer `EVENTS` del objeto cargado. Sale del `Ebpf` con
    /// `take_map`: el mapa en vivo lo lee un task aparte y no vuelve a tocar este
    /// `Ebpf`, así que llevárselo evita compartir el `Ebpf` entre el enforcement y
    /// el lector.
    fn tomar_eventos(&mut self) -> Option<aya::maps::RingBuf<aya::maps::MapData>> {
        let mapa = self.ebpf.take_map(crate::firewall::mapa::MAPA_EVENTOS)?;
        aya::maps::RingBuf::try_from(mapa).ok()
    }
}

impl MotorBpf for MotorAya {
    fn adjuntar(&mut self, nombre: &str) -> Result<(), String> {
        let programa: &mut CgroupSockAddr = self
            .ebpf
            .program_mut(nombre)
            .ok_or_else(|| format!("el objeto BPF no tiene el programa «{nombre}»"))?
            .try_into()
            .map_err(|e| format!("«{nombre}» no es un programa cgroup/connect: {e}"))?;

        programa
            .load()
            .map_err(|e| describir_adjunto(nombre, "cargar", &con_causas(&e)))?;

        // El cgroup raíz se abre como archivo; aya adjunta por su descriptor.
        let cgroup = std::fs::File::open(CGROUP_RAIZ)
            .map_err(|e| format!("no se pudo abrir {CGROUP_RAIZ} para adjuntar «{nombre}»: {e}"))?;

        // `Single`, no `AllowMultiple`, por una razón empírica: con `AllowMultiple`
        // aya adjunta por link (`bpf_link_create`), y este kernel (CachyOS 7.3.1)
        // lo rechaza para `cgroup/connect` con EINVAL —verificado como root, la
        // prueba de integración falla ahí—. `Single` usa el `BPF_PROG_ATTACH`
        // legacy, que el kernel sí acepta. El riesgo de co-inquilinos (que otro
        // adjunto quiera el gancho connect de la raíz y `Single` lo rechace) queda
        // como investigación futura si aparece; que ande el kill-switch manda.
        programa
            .attach(cgroup, CgroupAttachMode::Single)
            .map_err(|e| describir_adjunto(nombre, "adjuntar", &con_causas(&e)))?;

        Ok(())
    }

    fn insertar(&mut self, clave: u64, valor: u8) -> Result<(), MapError> {
        self.mapa()?.insert(clave, valor, 0)
    }

    fn quitar(&mut self, clave: u64) -> Result<(), MapError> {
        self.mapa()?.remove(&clave)
    }

    fn insertar_ip(&mut self, pid_key: u64, ip: [u8; 16]) -> Result<(), MapError> {
        self.mapa_dominio()?
            .insert(clave_dominio(pid_key, ip), DENY, 0)
    }

    fn quitar_ip(&mut self, pid_key: u64, ip: [u8; 16]) -> Result<(), MapError> {
        self.mapa_dominio()?.remove(&clave_dominio(pid_key, ip))
    }

    fn marcar_forzado(&mut self, pid_key: u64, flags: u8) -> Result<(), MapError> {
        self.mapa_forzar()?.insert(pid_key, flags, 0)
    }

    fn quitar_forzado(&mut self, pid_key: u64) -> Result<(), MapError> {
        self.mapa_forzar()?.remove(&pid_key)
    }

    fn insertar_resolvedor(&mut self, ip: [u8; 16]) -> Result<(), MapError> {
        self.mapa_resolvedores()?.insert(Ip16(ip), 1, 0)
    }

    fn quitar_resolvedor(&mut self, ip: [u8; 16]) -> Result<(), MapError> {
        self.mapa_resolvedores()?.remove(&Ip16(ip))
    }

    fn insertar_doh(&mut self, ip: [u8; 16]) -> Result<(), MapError> {
        self.mapa_doh()?.insert(Ip16(ip), 1, 0)
    }
}

/// Un motor de mentira para ejercitar la lógica de `Firewall` y de `Enforcer`
/// sin ser root ni cargar un programa BPF. Anota lo que se le pide y devuelve lo
/// que se le programó.
///
/// Vive a nivel de módulo (no dentro de `mod tests`) para que el submódulo
/// `enrolar` también pueda probar sus adapters con un cortafuegos de mentira.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct MotorFalso {
    /// Programas que se le pidió adjuntar, en orden.
    pub(crate) adjuntados: Vec<String>,
    /// Si está, el programa con ese nombre falla al adjuntar con ese mensaje.
    pub(crate) falla_al_adjuntar: Option<(String, String)>,
    /// Lo escrito: `(clave, valor)` de cada `insertar`.
    pub(crate) insertados: Vec<(u64, u8)>,
    /// Lo quitado: cada `clave` de `quitar`.
    pub(crate) quitados: Vec<u64>,
    /// Si está, `insertar` falla con este error.
    pub(crate) falla_al_insertar: Option<MapError>,
    /// Si está, `quitar` falla con este error.
    pub(crate) falla_al_quitar: Option<MapError>,
    /// Lo escrito en `DOMAIN_BLOCKED`: `(clave de pid, IP)` de cada `insertar_ip`.
    pub(crate) insertados_ip: Vec<(u64, [u8; 16])>,
    /// Lo quitado de `DOMAIN_BLOCKED`: cada `(clave de pid, IP)` de `quitar_ip`.
    pub(crate) quitados_ip: Vec<(u64, [u8; 16])>,
    /// Si está, `insertar_ip` falla con este error (para el fail-closed del mapa
    /// de dominio lleno).
    pub(crate) falla_al_insertar_ip: Option<MapError>,
    /// Lo escrito en `FORCE_RESOLVER`: `(clave de pid, flags)` de cada
    /// `marcar_forzado`, en orden.
    pub(crate) forzados: Vec<(u64, u8)>,
    /// Lo quitado de `FORCE_RESOLVER`: cada `clave de pid` de `quitar_forzado`.
    pub(crate) desforzados: Vec<u64>,
    /// Si está, `marcar_forzado` falla una vez con este error.
    pub(crate) falla_al_forzar: Option<MapError>,
    /// Lo escrito en `SYSTEM_RESOLVERS`: cada IP de `insertar_resolvedor`.
    pub(crate) resolvedores_insertados: Vec<[u8; 16]>,
    /// Lo quitado de `SYSTEM_RESOLVERS`: cada IP de `quitar_resolvedor`.
    pub(crate) resolvedores_quitados: Vec<[u8; 16]>,
    /// Lo escrito en `KNOWN_DOH`: cada IP de `insertar_doh`.
    pub(crate) doh_insertados: Vec<[u8; 16]>,
}

#[cfg(test)]
impl MotorBpf for MotorFalso {
    fn adjuntar(&mut self, nombre: &str) -> Result<(), String> {
        if let Some((cual, motivo)) = &self.falla_al_adjuntar {
            if cual == nombre {
                return Err(motivo.clone());
            }
        }
        self.adjuntados.push(nombre.to_string());
        Ok(())
    }

    fn insertar(&mut self, clave: u64, valor: u8) -> Result<(), MapError> {
        if let Some(e) = self.falla_al_insertar.take() {
            return Err(e);
        }
        self.insertados.push((clave, valor));
        Ok(())
    }

    fn quitar(&mut self, clave: u64) -> Result<(), MapError> {
        if let Some(e) = self.falla_al_quitar.take() {
            return Err(e);
        }
        self.quitados.push(clave);
        Ok(())
    }

    fn insertar_ip(&mut self, pid_key: u64, ip: [u8; 16]) -> Result<(), MapError> {
        if let Some(e) = self.falla_al_insertar_ip.take() {
            return Err(e);
        }
        self.insertados_ip.push((pid_key, ip));
        Ok(())
    }

    fn quitar_ip(&mut self, pid_key: u64, ip: [u8; 16]) -> Result<(), MapError> {
        self.quitados_ip.push((pid_key, ip));
        Ok(())
    }

    fn marcar_forzado(&mut self, pid_key: u64, flags: u8) -> Result<(), MapError> {
        if let Some(e) = self.falla_al_forzar.take() {
            return Err(e);
        }
        self.forzados.push((pid_key, flags));
        Ok(())
    }

    fn quitar_forzado(&mut self, pid_key: u64) -> Result<(), MapError> {
        self.desforzados.push(pid_key);
        Ok(())
    }

    fn insertar_resolvedor(&mut self, ip: [u8; 16]) -> Result<(), MapError> {
        self.resolvedores_insertados.push(ip);
        Ok(())
    }

    fn quitar_resolvedor(&mut self, ip: [u8; 16]) -> Result<(), MapError> {
        self.resolvedores_quitados.push(ip);
        Ok(())
    }

    fn insertar_doh(&mut self, ip: [u8; 16]) -> Result<(), MapError> {
        self.doh_insertados.push(ip);
        Ok(())
    }
}

/// El cortafuegos de mentira listo para `Enforcer`, para las pruebas de los dos
/// módulos.
#[cfg(test)]
pub(crate) fn enforcer_falso() -> Enforcer<MotorFalso> {
    Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).expect("adjuntar con el falso"))
}

/// Un enforcer de mentira con un corte M0 fallido AMBIGUO en cola, para las pruebas
/// del barrido periódico (#158): el pid 42 sigue marcado bajo 1000 y el `block` de
/// `(2000, 42)` falló por mapa lleno. El reintento acotado difiere esa entrada (el
/// pid está marcado bajo otro uid), así que tras él `hay_cortes_fallidos()` sigue
/// siendo `true` aunque el mapa ya se haya recuperado.
#[cfg(test)]
pub(crate) fn enforcer_con_corte_fallido_m0() -> Enforcer<MotorFalso> {
    let mut e = enforcer_falso();
    e.block_with_identity(1000, 42, "/usr/bin/app", 111)
        .expect("marcador viejo");
    e.firewall.motor.falla_al_insertar = Some(MapError::SyscallError(SyscallError {
        call: "bpf_map_update_elem",
        io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
    }));
    assert!(e
        .block_with_identity(2000, 42, "/usr/bin/app", 100)
        .is_err());
    assert!(e.hay_cortes_fallidos());
    e
}

#[cfg(test)]
impl<M: MotorBpf> Enforcer<M> {
    /// El motor de mentira por dentro, para que las pruebas lean lo que se le
    /// pidió marcar o quitar.
    pub(crate) fn motor(&self) -> &M {
        &self.firewall.motor
    }

    /// Las IPs que un pid tiene cortadas por dominio ahora mismo, para las
    /// pruebas. `None` si el pid no está enrolado por dominio.
    pub(crate) fn ips_dominio(&self, pid: u32) -> Option<Vec<[u8; 16]>> {
        self.dominio.get(&pid).map(|d| {
            let mut v: Vec<[u8; 16]> = d.ips.iter().copied().collect();
            v.sort();
            v
        })
    }

    /// Cuántos pids hay enrolados por dominio.
    pub(crate) fn dominio_marcados(&self) -> usize {
        self.dominio.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Error as IoError;

    /// El `MapError` que aya 0.14 produce de verdad al quitar una clave ausente:
    /// `bpf_map_delete_elem` falla con `ENOENT`, que llega como `SyscallError`
    /// con un `io_error` de clase `NotFound`.
    fn error_clave_ausente() -> MapError {
        MapError::SyscallError(SyscallError {
            call: "bpf_map_delete_elem",
            io_error: IoError::from_raw_os_error(libc::ENOENT),
        })
    }

    /// El `MapError` de un mapa lleno: `bpf_map_update_elem` falla con `E2BIG`.
    fn error_mapa_lleno() -> MapError {
        MapError::SyscallError(SyscallError {
            call: "bpf_map_update_elem",
            io_error: IoError::from_raw_os_error(libc::E2BIG),
        })
    }

    // ── Funciones puras ──────────────────────────────────────────────────────

    /// La clave tiene que ser exactamente la que calcula el programa BPF:
    /// `(uid << 32 | pid)`. Si un lado cambia, un pid marcado por el daemon no
    /// es el que el programa consulta, y el bloqueo no hace nada sin que nada
    /// falle. Los casos cubren el pid y el uid en los dos medios de la palabra.
    #[test]
    fn la_clave_pone_el_uid_arriba_y_el_pid_abajo() {
        assert_eq!(clave(0, 0), 0);
        assert_eq!(clave(0, 1), 1);
        assert_eq!(clave(1, 0), 1 << 32);
        assert_eq!(clave(1, 2), (1 << 32) | 2);
        // Valores máximos en cada mitad, sin pisarse.
        assert_eq!(clave(u32::MAX, u32::MAX), u64::MAX);
        assert_eq!(clave(0xABCD, 0x1234), 0x0000_ABCD_0000_1234);
    }

    /// El pid nunca se cuela en la mitad del uid ni al revés: dos procesos con el
    /// mismo pid en usuarios distintos dan claves distintas (el caso que el uid
    /// en la clave existe para cubrir en el enganche a la raíz).
    #[test]
    fn mismo_pid_distinto_usuario_da_claves_distintas() {
        assert_ne!(clave(1000, 4242), clave(1001, 4242));
    }

    /// `DENY` es el byte que el programa BPF interpreta como «cortar». Si se
    /// cambia acá sin cambiarlo allá, el daemon marcaría con un valor que el
    /// programa trata como «permitir», y el bloqueo quedaría inerte.
    #[test]
    fn el_valor_de_denegar_es_uno() {
        assert_eq!(DENY, 1);
    }

    /// El error que de verdad produce aya 0.14 al quitar una clave ausente
    /// (`SyscallError`/`NotFound`) se reconoce como ausente, igual que el
    /// `KeyNotFound` histórico. Un error de otra clase, no.
    #[test]
    fn reconoce_la_clave_ausente_en_las_dos_formas_y_no_otros_errores() {
        assert!(es_clave_ausente(&error_clave_ausente()));
        assert!(es_clave_ausente(&MapError::KeyNotFound));
        // Un `SyscallError` que no es «no existe» (p. ej. EPERM) es un error real.
        assert!(!es_clave_ausente(&MapError::SyscallError(SyscallError {
            call: "bpf_map_delete_elem",
            io_error: IoError::from_raw_os_error(libc::EPERM),
        })));
        // Y cualquier otra variante tampoco cuenta como ausente.
        assert!(!es_clave_ausente(&MapError::InvalidName {
            name: "BLOCKED".to_string()
        }));
    }

    /// Un mapa lleno (`E2BIG`/`ENOSPC`) se reconoce como tal y ninguna otra cosa:
    /// de eso depende que el fail-closed se registre ruidoso en vez de pasar como
    /// un error cualquiera.
    #[test]
    fn reconoce_el_mapa_lleno_y_no_otros_errores() {
        assert!(es_mapa_lleno(&error_mapa_lleno()));
        assert!(es_mapa_lleno(&MapError::SyscallError(SyscallError {
            call: "bpf_map_update_elem",
            io_error: IoError::from_raw_os_error(libc::ENOSPC),
        })));
        // Un error que no es «lleno» (p. ej. EPERM) no cuenta.
        assert!(!es_mapa_lleno(&MapError::SyscallError(SyscallError {
            call: "bpf_map_update_elem",
            io_error: IoError::from_raw_os_error(libc::EPERM),
        })));
        assert!(!es_mapa_lleno(&error_clave_ausente()));
    }

    /// `block` sobre el mapa lleno da un error que nombra el tope y dice que el
    /// corte NO se aplicó: el llamador necesita eso para registrarlo ruidoso.
    #[test]
    fn block_con_el_mapa_lleno_lo_dice_claro() {
        let motor = MotorFalso {
            falla_al_insertar: Some(error_mapa_lleno()),
            ..Default::default()
        };
        let mut fw = Firewall::con_motor(motor).unwrap();
        let err = fw
            .block(1000, 42)
            .expect_err("el mapa lleno tiene que dar Err");
        assert!(err.contains(&CAPACIDAD_BLOCKED.to_string()), "{err}");
        assert!(err.contains("NO se está aplicando"), "{err}");
    }

    /// El mensaje de un fallo de carga nombra la syscall `bpf` de la unidad y las
    /// capacidades: es lo que hace la diferencia entre diagnosticar «falta el
    /// permiso» y «el kernel no tiene BPF».
    #[test]
    fn el_error_de_carga_es_accionable() {
        let msg = describir_carga("EPERM (os error 1)");
        assert!(msg.contains("EPERM (os error 1)"));
        assert!(msg.contains("SystemCallFilter=bpf"));
        assert!(msg.contains("CAP_BPF") && msg.contains("CAP_NET_ADMIN"));
    }

    /// El mensaje de un fallo de adjuntar nombra la acción, el programa, el
    /// cgroup y la capacidad que falta.
    #[test]
    fn el_error_de_adjuntar_es_accionable() {
        let msg = describir_adjunto("connect4", "adjuntar", "EPERM (os error 1)");
        assert!(msg.contains("connect4"));
        assert!(msg.contains("adjuntar"));
        assert!(msg.contains(CGROUP_RAIZ));
        assert!(msg.contains("CAP_NET_ADMIN"));
    }

    // ── Flujo de adjuntar ────────────────────────────────────────────────────

    /// `con_motor` adjunta los dos programas, en orden, y envuelve el motor.
    #[test]
    fn con_motor_adjunta_connect4_y_connect6_en_orden() {
        let fw = Firewall::con_motor(MotorFalso::default())
            .expect("adjuntar los dos no debería fallar con el motor de mentira");
        assert_eq!(fw.motor.adjuntados, vec!["connect4", "connect6"]);
    }

    /// Si adjuntar el segundo programa falla, `con_motor` devuelve ese error y no
    /// un cortafuegos a medio adjuntar: falla cerrado.
    #[test]
    fn con_motor_propaga_el_error_de_adjuntar_y_falla_cerrado() {
        let motor = MotorFalso {
            falla_al_adjuntar: Some(("connect6".to_string(), "sin CAP_NET_ADMIN".to_string())),
            ..Default::default()
        };
        let err = Firewall::con_motor(motor)
            .map(drop)
            .expect_err("un fallo al adjuntar connect6 tiene que propagarse");
        assert!(err.contains("sin CAP_NET_ADMIN"));
    }

    // ── block / unblock ──────────────────────────────────────────────────────

    /// `block` escribe `(clave(uid, pid), DENY)` en el mapa.
    #[test]
    fn block_marca_la_clave_con_deny() {
        let mut fw = Firewall::con_motor(MotorFalso::default()).unwrap();
        fw.block(1000, 4242).expect("marcar no debería fallar");
        assert_eq!(fw.motor.insertados, vec![(clave(1000, 4242), DENY)]);
    }

    /// Un fallo de escritura del mapa llega como `Err` con el pid, el uid y el
    /// motivo: el mensaje accionable que el llamador necesita.
    #[test]
    fn block_devuelve_un_error_accionable_si_falla_la_escritura() {
        let motor = MotorFalso {
            falla_al_insertar: Some(MapError::InvalidName {
                name: "BLOCKED".to_string(),
            }),
            ..Default::default()
        };
        let mut fw = Firewall::con_motor(motor).unwrap();
        let err = fw
            .block(7, 99)
            .expect_err("una escritura fallida tiene que dar Err");
        assert!(err.contains("99") && err.contains("uid 7"));
    }

    /// `unblock` quita la clave del mapa en el caso normal.
    #[test]
    fn unblock_quita_la_clave() {
        let mut fw = Firewall::con_motor(MotorFalso::default()).unwrap();
        fw.unblock(1000, 4242).expect("desmarcar no debería fallar");
        assert_eq!(fw.motor.quitados, vec![clave(1000, 4242)]);
    }

    /// Desmarcar un pid ausente es éxito, no error: aya 0.14 devuelve
    /// `SyscallError`/`NotFound`, y `unblock` tiene que tratarlo como «ya estaba
    /// en el estado deseado». Sin esto, limpiar un pid que ya salió daría `Err`.
    #[test]
    fn unblock_de_una_clave_ausente_es_exito() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_clave_ausente()),
            ..Default::default()
        };
        let mut fw = Firewall::con_motor(motor).unwrap();
        fw.unblock(1000, 4242)
            .expect("desmarcar una clave ausente tiene que ser Ok");
    }

    /// Un error de `quitar` que no es «ausente» sí es un fallo, con mensaje
    /// accionable.
    #[test]
    fn unblock_devuelve_error_ante_un_fallo_real() {
        let motor = MotorFalso {
            falla_al_quitar: Some(MapError::SyscallError(SyscallError {
                call: "bpf_map_delete_elem",
                io_error: IoError::from_raw_os_error(libc::EPERM),
            })),
            ..Default::default()
        };
        let mut fw = Firewall::con_motor(motor).unwrap();
        let err = fw
            .unblock(7, 99)
            .expect_err("un fallo real al quitar tiene que dar Err");
        assert!(err.contains("99") && err.contains("uid 7"));
    }

    // ── Enforcer: contabilidad de pids marcados y reconciliación ──────────────

    /// `bloquear` escribe el mapa y anota el pid como marcado; `limpiar` lo
    /// desmarca usando el uid anotado —que es lo único que queda cuando el
    /// proceso ya salió—.
    #[test]
    fn el_enforcer_marca_y_limpia_recordando_el_uid() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.bloquear(1000, 42).expect("marcar");
        assert_eq!(e.marcados(), 1);
        assert_eq!(e.firewall.motor.insertados, vec![(clave(1000, 42), DENY)]);

        // Limpiar sin pasar el uid: lo reconstruye de lo anotado.
        e.limpiar(42).expect("limpiar");
        assert_eq!(e.marcados(), 0);
        assert_eq!(e.firewall.motor.quitados, vec![clave(1000, 42)]);
    }

    /// Limpiar un pid que no teníamos marcado no hace nada (ni toca el mapa): un
    /// `exit` de un proceso que nunca cortamos no es un error.
    #[test]
    fn limpiar_lo_no_marcado_no_hace_nada() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.limpiar(42).expect("no es error");
        assert!(e.firewall.motor.quitados.is_empty());
    }

    /// Fail-closed: si la escritura del mapa falla, el pid **no** queda anotado
    /// como marcado —no se finge que el corte está aplicado— y el error sube.
    #[test]
    fn el_enforcer_no_anota_lo_que_no_pudo_marcar() {
        let motor = MotorFalso {
            falla_al_insertar: Some(error_mapa_lleno()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        assert!(e.bloquear(1000, 42).is_err());
        assert_eq!(
            e.marcados(),
            0,
            "un pid que no se pudo cortar no puede figurar como cortado"
        );
    }

    /// `reconciliar` marca los que faltan y limpia los que sobran, llevando lo
    /// marcado a coincidir con lo deseado. Es el barrido inicial y la
    /// resincronización al cambiar el switch.
    #[test]
    fn reconciliar_marca_los_que_faltan_y_limpia_los_que_sobran() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());

        // Barrido inicial: nada marcado, se piden dos.
        let mut deseados = HashMap::new();
        deseados.insert(42u32, 1000u32);
        deseados.insert(43u32, 1000u32);
        assert!(e.reconciliar(&deseados, &HashSet::new()).is_empty());
        assert_eq!(e.marcados(), 2);

        // Ahora se quita el switch de uno y aparece otro: 42 se limpia, 44 entra.
        let mut deseados2 = HashMap::new();
        deseados2.insert(43u32, 1000u32);
        deseados2.insert(44u32, 1001u32);
        assert!(e.reconciliar(&deseados2, &HashSet::new()).is_empty());
        assert_eq!(e.marcados(), 2);
        assert_eq!(
            e.firewall.motor.quitados,
            vec![clave(1000, 42)],
            "sólo el que salió del conjunto se limpia"
        );
    }

    /// Un pid que no se pudo marcar en la reconciliación no corta la operación:
    /// se junta el error y se siguen marcando los demás.
    #[test]
    fn reconciliar_junta_errores_y_no_corta() {
        let motor = MotorFalso {
            falla_al_insertar: Some(error_mapa_lleno()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        let mut deseados = HashMap::new();
        deseados.insert(42u32, 1000u32);
        deseados.insert(43u32, 1000u32);
        let errores = e.reconciliar(&deseados, &HashSet::new());
        // El primer insert falla (MotorFalso falla una vez), el segundo entra.
        assert_eq!(errores.len(), 1);
        assert_eq!(e.marcados(), 1);
    }

    /// El `MapError` de un fallo real del borrado del mapa (no «clave ausente»):
    /// `bpf_map_delete_elem` falla con `EPERM`.
    fn error_borrado_real() -> MapError {
        MapError::SyscallError(SyscallError {
            call: "bpf_map_delete_elem",
            io_error: IoError::from_raw_os_error(libc::EPERM),
        })
    }

    /// Fail-closed: si el `unblock` falla de verdad (el pid sigue cortado en el
    /// mapa), el pid **sigue marcado** para que un barrido posterior lo reintente,
    /// y el error sube. Sacarlo antes dejaba el corte pegado hasta que el proceso
    /// saliera.
    #[test]
    fn limpiar_con_unblock_que_falla_de_verdad_deja_el_pid_marcado() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_borrado_real()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        e.bloquear(1000, 42).expect("marcar");
        assert_eq!(e.marcados(), 1);

        assert!(e.limpiar(42).is_err(), "un fallo real tiene que subir");
        assert_eq!(
            e.marcados(),
            1,
            "el pid sigue cortado en el mapa: tiene que seguir marcado para reintentar"
        );
        assert!(e.firewall.motor.quitados.is_empty());
    }

    /// Un barrido posterior reintenta el pid que no se pudo limpiar: la primera
    /// pasada falla y lo deja marcado; la segunda (el motor ya no falla) lo saca.
    #[test]
    fn un_reconciliar_posterior_reintenta_el_pid_que_no_se_pudo_limpiar() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_borrado_real()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        let mut deseados = HashMap::new();
        deseados.insert(42u32, 1000u32);
        assert!(e.reconciliar(&deseados, &HashSet::new()).is_empty());
        assert_eq!(e.marcados(), 1);

        // El pid deja de ser deseado: es un sobrante y hay que limpiarlo.
        let ninguno = HashMap::new();
        let errores = e.reconciliar(&ninguno, &HashSet::new());
        assert!(!errores.is_empty(), "la primera limpieza falla de verdad");
        assert_eq!(e.marcados(), 1, "queda marcado para el próximo barrido");

        let errores = e.reconciliar(&ninguno, &HashSet::new());
        assert!(errores.is_empty(), "el reintento tiene éxito: {errores:?}");
        assert_eq!(e.marcados(), 0);
        assert_eq!(e.firewall.motor.quitados, vec![clave(1000, 42)]);
    }

    /// Fail-closed ante un pid reciclado: si una limpieza falló de verdad, el
    /// marcador `pid -> uid viejo` sigue en pie. Si el kernel recicla ese pid para
    /// un proceso de otro uid y se pide cortarlo, `reconciliar` tiene que volver a
    /// bloquear con el uid nuevo; mirar sólo el pid lo salteaba y el proceso nuevo
    /// quedaba con red pese a lo pedido.
    #[test]
    fn reconciliar_rebloquea_un_pid_reciclado_bajo_otro_uid() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_borrado_real()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        e.bloquear(1000, 42).expect("marcar con el uid viejo");
        // El pid sobra y su limpieza falla de verdad: queda marcado con el uid viejo.
        let errores = e.reconciliar(&HashMap::new(), &HashSet::new());
        assert!(!errores.is_empty());
        assert_eq!(e.marcados(), 1);

        // El pid vuelve reciclado bajo otro uid y se pide cortarlo.
        let mut deseados = HashMap::new();
        deseados.insert(42u32, 2000u32);
        let errores = e.reconciliar(&deseados, &HashSet::new());
        assert!(errores.is_empty(), "{errores:?}");
        assert!(
            e.firewall
                .motor
                .insertados
                .contains(&(clave(2000, 42), DENY)),
            "tiene que escribir la clave del uid nuevo: {:?}",
            e.firewall.motor.insertados
        );
        assert_eq!(e.marcados(), 1);
    }

    /// Guarda del caso éxito: «clave ausente» (ENOENT) es éxito para `unblock`, así
    /// que `limpiar` saca el pid igual y no retiene de más.
    #[test]
    fn limpiar_con_clave_ausente_saca_el_pid() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_clave_ausente()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        e.bloquear(1000, 42).expect("marcar");
        e.limpiar(42).expect("clave ausente es éxito");
        assert_eq!(e.marcados(), 0);
    }

    /// #148: una limpieza que falla de verdad deja la clave pendiente; si el pid
    /// se recicla bajo otro uid y se re-bloquea, `marcados` pierde el uid viejo
    /// pero la clave huérfana sigue en `limpiezas_pendientes` y el barrido la
    /// borra por identidad completa.
    #[test]
    fn la_clave_huerfana_por_reciclaje_tras_una_limpieza_fallida_se_borra_en_el_barrido() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_borrado_real()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        e.bloquear(1000, 42).expect("marcar con el uid viejo");
        let errores = e.reconciliar(&HashMap::new(), &HashSet::new());
        assert!(!errores.is_empty(), "la limpieza falla de verdad");
        assert_eq!(e.limpiezas_pendientes(), 1);

        // El pid vuelve reciclado bajo otro uid; el motor ya no falla.
        let mut deseados = HashMap::new();
        deseados.insert(42u32, 2000u32);
        let errores = e.reconciliar(&deseados, &HashSet::new());
        assert!(errores.is_empty(), "{errores:?}");
        assert!(
            e.firewall.motor.quitados.contains(&clave(1000, 42)),
            "la clave huérfana del uid viejo tiene que borrarse: {:?}",
            e.firewall.motor.quitados
        );
        assert_eq!(e.limpiezas_pendientes(), 0);
        assert_eq!(e.marcados(), 1, "el pid sigue cortado bajo el uid nuevo");
    }

    /// #148: pisar un pid marcado con otro uid (salida perdida) deja huérfana la
    /// clave vieja: `bloquear` la anota para reintentar su borrado.
    #[test]
    fn bloquear_un_pid_marcado_bajo_otro_uid_anota_la_clave_huerfana() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.bloquear(1000, 42).expect("primero");
        assert_eq!(e.limpiezas_pendientes(), 0);
        e.bloquear(2000, 42).expect("reciclado bajo otro uid");
        assert_eq!(e.limpiezas_pendientes(), 1);
        assert_eq!(e.marcados(), 1);
    }

    /// Re-bloquear a propósito la misma identidad que estaba pendiente de limpiar
    /// la saca de pendientes: ahora está cortada porque se pidió.
    #[test]
    fn rebloquear_la_misma_identidad_la_saca_de_pendientes() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_borrado_real()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        e.bloquear(1000, 42).expect("marcar");
        assert!(e.limpiar(42).is_err());
        assert_eq!(e.limpiezas_pendientes(), 1);

        e.bloquear(1000, 42).expect("re-bloqueo a propósito");
        assert_eq!(e.limpiezas_pendientes(), 0);
    }

    /// El loop de sobrantes ya reintenta la identidad que `marcados` todavía
    /// apunta; si esa limpieza falla, el loop de pendientes no la reintenta en el
    /// mismo barrido (sería un segundo intento y un error duplicado): queda para
    /// el próximo, y sólo entonces se borra, una sola vez.
    #[test]
    fn el_barrido_no_reintenta_en_la_misma_vuelta_una_identidad_marcada_y_pendiente() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_borrado_real()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        e.bloquear(1000, 42).expect("marcar");

        let errores = e.reconciliar(&HashMap::new(), &HashSet::new());
        assert_eq!(errores.len(), 1, "un solo error, sin duplicar: {errores:?}");
        assert!(
            e.firewall.motor.quitados.is_empty(),
            "no hay segundo intento en la misma vuelta: {:?}",
            e.firewall.motor.quitados
        );
        assert_eq!((e.marcados(), e.limpiezas_pendientes()), (1, 1));

        let errores = e.reconciliar(&HashMap::new(), &HashSet::new());
        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(
            e.firewall.motor.quitados,
            vec![clave(1000, 42)],
            "una sola baja de esa clave"
        );
        assert_eq!((e.marcados(), e.limpiezas_pendientes()), (0, 0));
    }

    /// #148: si un pid quedó marcado y pendiente (su `unblock` falló de verdad) y
    /// después vuelve a ser deseado con la misma identidad, la pendiente está
    /// obsoleta: la clave se corta a propósito. Tiene que drenarse, o el barrido
    /// periódico reescanearía `/proc` sin fin mientras el pid viva.
    #[test]
    fn una_identidad_pendiente_que_vuelve_a_ser_deseada_deja_de_estar_pendiente() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_borrado_real()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        e.bloquear(1000, 42).expect("marcar");
        let errores = e.reconciliar(&HashMap::new(), &HashSet::new());
        assert!(!errores.is_empty(), "la limpieza falla de verdad");
        assert_eq!((e.marcados(), e.limpiezas_pendientes()), (1, 1));

        let mut deseados = HashMap::new();
        deseados.insert(42u32, 1000u32);
        let vivos: HashSet<u32> = std::iter::once(42).collect();
        let errores = e.reconciliar(&deseados, &vivos);
        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.limpiezas_pendientes(), 0);
        assert!(!e.hay_pendientes_m0());
        assert_eq!(e.marcados(), 1, "el corte sigue en pie");
        assert!(e.firewall.motor.quitados.is_empty());
    }

    /// #148: una identidad que vuelve a ser deseada deja de estar pendiente ANTES
    /// del `block`. Si el `block` falla, la clave sigue presente pero ya es la
    /// deseada: el reintento acotado no puede borrarla (sería un fail-open hasta el
    /// próximo evento).
    #[test]
    fn el_reintento_periodico_no_descorta_una_identidad_redeseada_tras_un_block_fallido() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.bloquear(1000, 42).expect("uid viejo");
        e.bloquear(2000, 42).expect("reciclado bajo otro uid");
        e.limpiar(42).expect("limpia el uid nuevo");
        assert_eq!((e.marcados(), e.limpiezas_pendientes()), (0, 1));

        // (1000,42) vuelve a ser deseada, pero el block falla.
        e.firewall.motor.falla_al_insertar = Some(error_borrado_real());
        assert!(e.bloquear(1000, 42).is_err());
        assert_eq!(
            e.limpiezas_pendientes(),
            0,
            "la identidad deseada no queda pendiente"
        );

        let errores = e.reintentar_pendientes_m0();
        assert!(errores.is_empty(), "{errores:?}");
        assert!(
            !e.firewall.motor.quitados.contains(&clave(1000, 42)),
            "la clave deseada se preserva: {:?}",
            e.firewall.motor.quitados
        );
    }

    /// El reintento acotado borra la huérfana sin tocar el corte vivo.
    #[test]
    fn reintentar_pendientes_m0_borra_la_huerfana_y_no_toca_el_corte_vivo() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.bloquear(1000, 42).expect("uid viejo");
        e.bloquear(2000, 42).expect("reciclado bajo otro uid");

        let errores = e.reintentar_pendientes_m0();
        assert!(errores.is_empty(), "{errores:?}");
        assert!(e.firewall.motor.quitados.contains(&clave(1000, 42)));
        assert!(!e.firewall.motor.quitados.contains(&clave(2000, 42)));
        assert_eq!(e.marcados(), 1);
        assert_eq!(e.limpiezas_pendientes(), 0);
    }

    /// Una limpieza de salida cuyo `unblock` falló conserva su marcador (#146): el
    /// pid ya salió, no es un corte deseado, así que el reintento periódico
    /// **reintenta el borrado** (#148) en vez de descartar la anotación.
    #[test]
    fn el_reintento_periodico_reintenta_el_borrado_de_una_limpieza_de_salida_fallida() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_borrado_real()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        e.bloquear(1000, 42).expect("marcar");
        assert!(e.limpiar(42).is_err());
        assert_eq!((e.marcados(), e.limpiezas_pendientes()), (1, 1));

        e.firewall.motor.falla_al_quitar = None;
        let errores = e.reintentar_pendientes_m0();
        assert!(errores.is_empty(), "{errores:?}");
        assert!(
            e.firewall.motor.quitados.contains(&clave(1000, 42)),
            "el reintento borra la clave: {:?}",
            e.firewall.motor.quitados
        );
        assert_eq!((e.marcados(), e.limpiezas_pendientes()), (0, 0));
    }

    /// Fail-open por reciclaje de pid: un corte fallido viejo no debe re-bloquearse
    /// (pisando el marcador) sobre el proceso nuevo que heredó el pid, porque la
    /// limpieza que eso encola descortaría al proceso vivo.
    #[test]
    fn un_corte_fallido_viejo_no_descorta_un_proceso_vivo_tras_reciclar_el_pid() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.firewall.motor.falla_al_insertar = Some(error_borrado_real());
        assert!(e.bloquear(1000, 42).is_err());
        assert_eq!(e.cortes_fallidos(), 1);
        e.limpiar(42).expect("el proceso sale");
        e.bloquear(2000, 42).expect("pid reciclado bajo otro uid");
        assert_eq!(e.marcados(), 1);

        for _ in 0..2 {
            let errores = e.reintentar_pendientes_m0();
            assert!(errores.is_empty(), "{errores:?}");
        }
        assert!(
            !e.firewall.motor.quitados.contains(&clave(2000, 42)),
            "el corte vivo jamás se descorta: {:?}",
            e.firewall.motor.quitados
        );
        assert!(e.firewall.motor.quitados.contains(&clave(1000, 42)));
        assert_eq!(e.marcados.get(&42), Some(&2000));
        assert_eq!((e.cortes_fallidos(), e.limpiezas_pendientes()), (0, 0));
    }

    /// Un corte fallido de un pid que ya salió no se re-bloquea (cortaría al
    /// próximo dueño del pid): se borra su clave posible.
    #[test]
    fn un_corte_fallido_de_un_pid_que_salio_no_se_rebloquea_sino_se_borra() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.firewall.motor.falla_al_insertar = Some(error_borrado_real());
        assert!(e.bloquear(1000, 42).is_err());
        e.limpiar(42).expect("el proceso sale");

        let errores = e.reintentar_pendientes_m0();
        assert!(errores.is_empty(), "{errores:?}");
        assert!(
            e.firewall.motor.insertados.is_empty(),
            "no se re-bloquea un pid que salió: {:?}",
            e.firewall.motor.insertados
        );
        assert!(e.firewall.motor.quitados.contains(&clave(1000, 42)));
        assert_eq!(
            (e.marcados(), e.cortes_fallidos(), e.limpiezas_pendientes()),
            (0, 0, 0)
        );
    }

    /// Igual, pero el evento de salida se perdió: no hay `limpiar`; lo cubre el
    /// `bloquear` exitoso del uid nuevo.
    #[test]
    fn un_corte_fallido_viejo_no_descorta_al_vivo_aunque_se_pierda_la_salida() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.firewall.motor.falla_al_insertar = Some(error_borrado_real());
        assert!(e.bloquear(1000, 42).is_err());
        e.bloquear(2000, 42).expect("pid reciclado bajo otro uid");

        for _ in 0..2 {
            let errores = e.reintentar_pendientes_m0();
            assert!(errores.is_empty(), "{errores:?}");
        }
        assert!(
            !e.firewall.motor.quitados.contains(&clave(2000, 42)),
            "el corte vivo jamás se descorta: {:?}",
            e.firewall.motor.quitados
        );
        assert!(e.firewall.motor.quitados.contains(&clave(1000, 42)));
        assert_eq!(e.marcados.get(&42), Some(&2000));
        assert_eq!((e.cortes_fallidos(), e.limpiezas_pendientes()), (0, 0));
    }

    /// #156: un pid que junta dos cortes fallidos bajo distinta identidad (dos
    /// `block` fallidos tras reciclar el pid) y sin ningún corte marcado no se
    /// resuelve en el reintento periódico: éste no sabe cuál es la identidad viva y
    /// re-bloquear la de menor uid mandaría la otra (quizá la deseada) a
    /// `limpiezas_pendientes`, que el próximo barrido borra (fail-open). Las dos
    /// quedan intactas para `reconciliar`, que sí tiene `deseados`.
    ///
    /// Se prueba con la deseada MAYOR (el caso del issue: `BTreeSet` recorre el menor
    /// uid primero), con la deseada MENOR y con uids no contiguos: el guard cubre la
    /// clase "más de una entrada por pid", no un uid puntual.
    #[test]
    fn el_reintento_no_descarta_el_corte_deseado_de_un_pid_con_dos_cortes_fallidos() {
        for (otro, deseado) in [(1000u32, 2000u32), (2000, 1000), (1000, 3000)] {
            let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
            e.firewall.motor.falla_al_insertar = Some(error_borrado_real());
            assert!(e.bloquear(otro, 42).is_err());
            e.firewall.motor.falla_al_insertar = Some(error_borrado_real());
            assert!(e.bloquear(deseado, 42).is_err());
            assert_eq!(
                (e.marcados(), e.cortes_fallidos()),
                (0, 2),
                "partida: dos cortes fallidos y ningún marcador ({otro}, {deseado})"
            );

            // El `block` del reintento tendría éxito (el motor ya está sano).
            let errores = e.reintentar_pendientes_m0();
            assert!(errores.is_empty(), "{errores:?}");
            assert!(
                e.firewall.motor.insertados.is_empty(),
                "el reintento no re-bloquea un pid ambiguo ({otro}, {deseado}): {:?}",
                e.firewall.motor.insertados
            );
            assert_eq!(
                (e.marcados(), e.cortes_fallidos(), e.limpiezas_pendientes()),
                (0, 2, 0),
                "ninguna de las dos se descarta ni se manda a borrar ({otro}, {deseado})"
            );
            assert!(
                e.firewall.motor.quitados.is_empty(),
                "no se borra ninguna clave: {:?}",
                e.firewall.motor.quitados
            );

            // `reconciliar` sí resuelve: corta la deseada y drena la otra.
            let mut deseados = HashMap::new();
            deseados.insert(42u32, deseado);
            let errores = e.reconciliar(&deseados, &HashSet::new());
            assert!(errores.is_empty(), "{errores:?}");
            assert_eq!(e.marcados.get(&42), Some(&deseado));
            assert_eq!(
                e.firewall.motor.insertados,
                vec![(clave(deseado, 42), 1)],
                "queda cortada la identidad deseada ({otro}, {deseado})"
            );
            assert!(e.firewall.motor.quitados.contains(&clave(otro, 42)));
            assert!(!e.firewall.motor.quitados.contains(&clave(deseado, 42)));
            assert_eq!((e.cortes_fallidos(), e.limpiezas_pendientes()), (0, 0));
        }
    }

    /// `hay_pendientes_m0` refleja el estado: falso al inicio, verdadero
    /// tras una limpieza fallida y falso tras el reintento exitoso.
    #[test]
    fn hay_pendientes_m0_sigue_el_ciclo_de_fallo_y_reintento() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_borrado_real()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        assert!(!e.hay_pendientes_m0());
        e.bloquear(1000, 42).expect("marcar");
        assert!(!e.hay_pendientes_m0());
        assert!(e.limpiar(42).is_err());
        assert!(e.hay_pendientes_m0());
        e.limpiar(42).expect("el reintento tiene éxito");
        assert!(!e.hay_pendientes_m0());
    }

    /// #155: un `block` duro fallido sobre una identidad re-deseada no pierde el
    /// seguimiento (queda en `cortes_fallidos`) ni abre la red (no se borra su
    /// clave). Con el mapa sano, el reintento la re-bloquea.
    #[test]
    fn un_block_fallido_sobre_una_redeseada_se_sigue_y_el_reintento_la_recorta() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.bloquear(1000, 42).expect("uid viejo");
        e.bloquear(2000, 42).expect("reciclado bajo otro uid");
        e.limpiar(42).expect("limpia el uid nuevo");
        assert_eq!((e.marcados(), e.limpiezas_pendientes()), (0, 1));

        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        assert!(e.bloquear(1000, 42).is_err());
        assert_eq!(e.cortes_fallidos(), 1, "el corte fallido no se pierde");
        assert_eq!(e.limpiezas_pendientes(), 0);
        assert_eq!(e.marcados(), 0, "no se finge un corte que no está");
        assert!(e.hay_pendientes_m0());
        assert!(
            !e.firewall.motor.quitados.contains(&clave(1000, 42)),
            "no se descorta: {:?}",
            e.firewall.motor.quitados
        );

        let errores = e.reintentar_pendientes_m0();
        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1, "re-bloqueada");
        assert_eq!(e.cortes_fallidos(), 0);
        assert!(!e.hay_pendientes_m0());
        assert!(
            !e.firewall.motor.quitados.contains(&clave(1000, 42)),
            "el reintento nunca descorta un corte deseado: {:?}",
            e.firewall.motor.quitados
        );
        assert!(e
            .firewall
            .motor
            .insertados
            .contains(&(clave(1000, 42), DENY)));
    }

    /// Si el reintento vuelve a fallar, el corte sigue anotado (fail-closed).
    #[test]
    fn si_el_reintento_del_corte_fallido_vuelve_a_fallar_sigue_anotado() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        assert!(e.bloquear(1000, 42).is_err());
        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        let errores = e.reintentar_pendientes_m0();
        assert_eq!(errores.len(), 1, "{errores:?}");
        assert_eq!((e.cortes_fallidos(), e.marcados()), (1, 0));
        assert!(e.hay_pendientes_m0());
        assert!(e.firewall.motor.quitados.is_empty());
    }

    /// #155: `reconciliar` re-bloquea un corte fallido que sigue deseado, sin
    /// descortarlo.
    #[test]
    fn reconciliar_recorta_un_corte_fallido_que_sigue_deseado_sin_descortarlo() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        assert!(e.bloquear(1000, 42).is_err());
        assert_eq!(e.cortes_fallidos(), 1);

        let mut deseados = HashMap::new();
        deseados.insert(42u32, 1000u32);
        let vivos: HashSet<u32> = std::iter::once(42).collect();
        let errores = e.reconciliar(&deseados, &vivos);
        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!((e.marcados(), e.cortes_fallidos()), (1, 0));
        assert!(e.firewall.motor.quitados.is_empty(), "no se descortó");
    }

    /// #155: si el pid ya no es deseado, `reconciliar` borra la clave que pudo
    /// quedar de una huérfana previa y suelta el seguimiento.
    #[test]
    fn reconciliar_borra_la_clave_de_un_corte_fallido_que_ya_no_es_deseado() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        assert!(e.bloquear(1000, 42).is_err());
        assert_eq!(e.cortes_fallidos(), 1);

        let errores = e.reconciliar(&HashMap::new(), &HashSet::new());
        assert!(errores.is_empty(), "{errores:?}");
        assert!(e.firewall.motor.quitados.contains(&clave(1000, 42)));
        assert_eq!(e.cortes_fallidos(), 0);
        assert!(!e.hay_pendientes_m0());
    }

    /// Mismo pid, ahora deseado bajo OTRO uid: se corta el nuevo y se borra la
    /// clave del viejo, sin tocar la del nuevo.
    #[test]
    fn reconciliar_con_el_pid_deseado_bajo_otro_uid_borra_solo_la_clave_del_corte_fallido() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        assert!(e.bloquear(1000, 42).is_err());

        let mut deseados = HashMap::new();
        deseados.insert(42u32, 2000u32);
        let vivos: HashSet<u32> = std::iter::once(42).collect();
        let errores = e.reconciliar(&deseados, &vivos);
        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!((e.marcados(), e.cortes_fallidos()), (1, 0));
        assert!(e.firewall.motor.quitados.contains(&clave(1000, 42)));
        assert!(!e.firewall.motor.quitados.contains(&clave(2000, 42)));
        assert!(e
            .firewall
            .motor
            .insertados
            .contains(&(clave(2000, 42), DENY)));
    }

    /// Un `block` duro fallido sobre una identidad que ya no es la deseada del pid
    /// (el pid sigue marcado bajo otro uid) se reconcilia: se borran ambas claves
    /// sobrantes y no queda nada anotado.
    #[test]
    fn reconciliar_tras_un_block_fallido_sobre_una_huerfana_limpia_las_dos_claves() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.bloquear(1000, 42).expect("marcar");
        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        assert!(e.bloquear(2000, 42).is_err());
        assert_eq!((e.marcados(), e.cortes_fallidos()), (1, 1));

        let errores = e.reconciliar(&HashMap::new(), &HashSet::new());
        assert!(errores.is_empty(), "{errores:?}");
        assert!(e.firewall.motor.quitados.contains(&clave(1000, 42)));
        assert!(e.firewall.motor.quitados.contains(&clave(2000, 42)));
        assert_eq!(
            (e.marcados(), e.cortes_fallidos(), e.limpiezas_pendientes()),
            (0, 0, 0)
        );
    }

    // ── Enforcer: bloqueo por dominio (M2) ────────────────────────────────────

    /// Una IP v4 en los 16 bytes del mapa: octetos en los primeros 4, cero el
    /// resto, como arma el programa BPF para `connect4`.
    fn ip16(a: u8, b: u8, c: u8, d: u8) -> [u8; 16] {
        let mut v = [0u8; 16];
        v[0] = a;
        v[1] = b;
        v[2] = c;
        v[3] = d;
        v
    }

    fn set(ips: &[[u8; 16]]) -> HashSet<[u8; 16]> {
        ips.iter().copied().collect()
    }

    /// Enrolar un pid por dominio escribe `(clave de pid, IP)` en el mapa por cada
    /// IP deseada, con la clave `(uid << 32 | pid)` —la misma de M0—, y lo anota.
    #[test]
    fn reconciliar_dominio_pid_corta_las_ips_deseadas() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        let b = ip16(192, 0, 2, 2);

        assert!(e
            .reconciliar_dominio_pid(1000, 42, "/usr/bin/vasak-mail", set(&[a, b]), true)
            .is_empty());
        assert_eq!(e.dominio_marcados(), 1);
        assert_eq!(e.ips_dominio(42), Some(vec![a, b]));

        let pid_key = clave(1000, 42);
        let mut escritas = e.motor().insertados_ip.clone();
        escritas.sort();
        assert_eq!(escritas, vec![(pid_key, a), (pid_key, b)]);
    }

    /// Un segundo reconcile con un conjunto distinto agrega lo nuevo y quita lo
    /// que salió —el `reconcile` lleva el pid al estado deseado—.
    #[test]
    fn reconciliar_dominio_pid_agrega_y_quita_la_diferencia() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        let b = ip16(192, 0, 2, 2);
        let c = ip16(192, 0, 2, 3);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a, b]), true);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[b, c]), true);

        assert_eq!(e.ips_dominio(42), Some(vec![b, c]));
        let pid_key = clave(1000, 42);
        assert_eq!(
            e.motor().quitados_ip,
            vec![(pid_key, a)],
            "sólo la que salió"
        );
        // b no se reescribió (ya estaba): sólo a y b en el primer paso, c en el segundo.
        assert!(e.motor().insertados_ip.contains(&(pid_key, c)));
        assert_eq!(
            e.motor()
                .insertados_ip
                .iter()
                .filter(|(_, ip)| *ip == b)
                .count(),
            1,
            "una IP que ya estaba no se reescribe"
        );
    }

    /// Reconciliar a un conjunto vacío un pid enrolado lo limpia entero: quita sus
    /// IPs y lo saca del enrolado. Es lo que pasa al borrar la regla de dominio.
    #[test]
    fn reconciliar_dominio_pid_a_vacio_limpia_el_pid() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);
        assert_eq!(e.dominio_marcados(), 1);

        assert!(e
            .reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), false)
            .is_empty());
        assert_eq!(e.dominio_marcados(), 0);
        assert_eq!(e.ips_dominio(42), None);
        assert_eq!(e.motor().quitados_ip, vec![(clave(1000, 42), a)]);
    }

    /// Un pid sin enrolar y sin IPs deseadas no toca el mapa: la gran mayoría de
    /// los `exec`/`fork` (binarios sin regla de dominio) pasa por acá sin costo.
    #[test]
    fn reconciliar_dominio_pid_sin_reglas_ni_enrolar_no_hace_nada() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        assert!(e
            .reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), false)
            .is_empty());
        assert_eq!(e.dominio_marcados(), 0);
        assert!(e.motor().insertados_ip.is_empty());
        assert!(e.motor().quitados_ip.is_empty());
    }

    /// Un binario con regla pero todavía sin IPs resueltas **enrola** el pid con un
    /// conjunto vacío: hace falta para que el empujón del snoop lo alcance después.
    #[test]
    fn reconciliar_dominio_pid_con_reglas_pero_sin_ips_enrola_vacio() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        assert!(e
            .reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), true)
            .is_empty());
        assert_eq!(
            e.dominio_marcados(),
            1,
            "queda enrolado aunque no corte nada"
        );
        assert_eq!(e.ips_dominio(42), Some(vec![]));
        assert!(e.motor().insertados_ip.is_empty(), "no escribió ninguna IP");
    }

    /// Fail-closed: si el mapa de dominio está lleno, la IP que no se pudo escribir
    /// **no** queda anotada como cortada —no se finge el corte— y el error sube.
    #[test]
    fn reconciliar_dominio_pid_fail_closed_no_anota_lo_que_no_pudo_cortar() {
        let motor = MotorFalso {
            falla_al_insertar_ip: Some(error_mapa_lleno()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        let a = ip16(192, 0, 2, 1);
        let b = ip16(192, 0, 2, 2);
        // La primera inserción falla (MotorFalso falla una vez), la segunda entra.
        let errores = e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a, b]), true);
        assert_eq!(errores.len(), 1);
        assert!(
            errores[0].contains("DOMAIN_BLOCKED está lleno"),
            "{}",
            errores[0]
        );
        // Sólo una de las dos quedó anotada: la que sí se pudo escribir.
        assert_eq!(e.ips_dominio(42).map(|v| v.len()), Some(1));
    }

    /// Limpiar un pid enrolado por dominio (su `exit`) quita sus IPs del mapa y lo
    /// saca del enrolado, aunque no tuviera kill-switch de M0.
    #[test]
    fn limpiar_un_pid_de_dominio_quita_sus_ips() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);
        e.limpiar(42).expect("limpiar");
        assert_eq!(e.dominio_marcados(), 0);
        assert_eq!(e.motor().quitados_ip, vec![(clave(1000, 42), a)]);
    }

    /// Reconciliar por binario alcanza a todos los pids vivos de ese `(uid, binary)`
    /// —lo que corre cuando el snoop ata una IP nueva al dominio—.
    #[test]
    fn reconciliar_dominio_binario_alcanza_a_todos_los_pids_del_binario() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        // Dos pids del mismo binario, uno de otro.
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);
        e.reconciliar_dominio_pid(1000, 43, "/app", set(&[a]), true);
        e.reconciliar_dominio_pid(1000, 99, "/otro", set(&[a]), true);

        let b = ip16(192, 0, 2, 2);
        e.reconciliar_dominio_binario(1000, "/app", set(&[a, b]), true);
        // Los dos pids de /app ganan b; el de /otro no.
        assert_eq!(e.ips_dominio(42), Some(vec![a, b]));
        assert_eq!(e.ips_dominio(43), Some(vec![a, b]));
        assert_eq!(e.ips_dominio(99), Some(vec![a]));
    }

    /// `pares_dominio` da los `(uid, binary)` distintos con pids enrolados, para el
    /// barrido de TTL.
    #[test]
    fn pares_dominio_da_los_binarios_distintos_enrolados() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);
        e.reconciliar_dominio_pid(1000, 43, "/app", set(&[a]), true);
        e.reconciliar_dominio_pid(1001, 50, "/app", set(&[a]), true);
        assert_eq!(
            e.pares_dominio(),
            vec![(1000, "/app".to_string()), (1001, "/app".to_string())]
        );
    }

    /// El kill-switch de M0 y el bloqueo por dominio conviven sobre el mismo pid y
    /// se limpian juntos al salir, sin pisarse: son dos mapas distintos.
    #[test]
    fn m0_y_dominio_conviven_y_se_limpian_juntos() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.bloquear(1000, 42).expect("M0");
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);
        assert_eq!(e.marcados(), 1);
        assert_eq!(e.dominio_marcados(), 1);

        e.limpiar(42).expect("limpiar");
        assert_eq!(e.marcados(), 0);
        assert_eq!(e.dominio_marcados(), 0);
        assert_eq!(e.motor().quitados, vec![clave(1000, 42)], "M0 limpio");
        assert_eq!(
            e.motor().quitados_ip,
            vec![(clave(1000, 42), a)],
            "dominio limpio"
        );
    }

    /// Arma un enforcer con el pid 42 (uid 1000, `/app`) cortado por M0 **y**
    /// enrolado por dominio con una IP. Devuelve la IP.
    fn enforcer_con_m0_y_dominio() -> (Enforcer<MotorFalso>, [u8; 16]) {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.bloquear(1000, 42).expect("M0");
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);
        assert_eq!((e.marcados(), e.dominio_marcados()), (1, 1));
        (e, a)
    }

    fn vivos_de(pid: u32) -> HashSet<u32> {
        HashSet::from([pid])
    }

    /// #150: un pid VIVO con la misma identidad que pierde el corte total (el
    /// usuario apaga el switch de red) baja M0 pero conserva su bloqueo de dominio:
    /// su regla de dominio no cambió.
    #[test]
    fn reconciliar_conserva_el_dominio_de_un_sobrante_vivo() {
        let (mut e, a) = enforcer_con_m0_y_dominio();

        let errores = e.reconciliar(&HashMap::new(), &vivos_de(42));

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 0, "el corte total tiene que bajar");
        assert_eq!(e.motor().quitados, vec![clave(1000, 42)], "M0 desmarcado");
        assert_eq!(e.dominio_marcados(), 1, "el pid sigue enrolado por dominio");
        assert_eq!(e.ips_dominio(42), Some(vec![a]));
        assert!(
            e.motor().quitados_ip.is_empty(),
            "no se le quita ninguna IP de dominio: {:?}",
            e.motor().quitados_ip
        );
    }

    /// No-regresión: un sobrante MUERTO (ya no figura entre los vivos) se limpia
    /// entero, las dos capas.
    #[test]
    fn reconciliar_limpia_las_dos_capas_de_un_sobrante_muerto() {
        let (mut e, a) = enforcer_con_m0_y_dominio();

        let errores = e.reconciliar(&HashMap::new(), &HashSet::new());

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 0);
        assert_eq!(e.dominio_marcados(), 0, "el muerto no deja dominio");
        assert_eq!(e.motor().quitados, vec![clave(1000, 42)]);
        assert_eq!(e.motor().quitados_ip, vec![(clave(1000, 42), a)]);
    }

    /// #150 (CodeRabbit): un pid enrolado SÓLO por dominio (sin corte total M0) que
    /// murió sin su evento Exit tiene que perder su M2 en el barrido: sus IPs salen
    /// del mapa de dominio, su clave sale de `FORCE_RESOLVER` y deja de figurar.
    #[test]
    fn reconciliar_limpia_el_dominio_de_un_pid_de_dominio_solo_que_murio() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);
        assert_eq!((e.marcados(), e.dominio_marcados()), (0, 1));

        let errores = e.reconciliar(&HashMap::new(), &HashSet::new());

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.dominio_marcados(), 0, "el muerto no deja enrolado");
        assert_eq!(
            e.motor().quitados_ip,
            vec![(clave(1000, 42), a)],
            "sus IPs salen de DOMAIN_BLOCKED"
        );
        assert_eq!(
            e.motor().desforzados,
            vec![clave(1000, 42)],
            "su clave sale de FORCE_RESOLVER"
        );
    }

    /// Cara complementaria: un pid de dominio solo que sigue VIVO con la misma
    /// identidad conserva su M2 (IPs y forzado) al reconciliar.
    #[test]
    fn reconciliar_conserva_el_dominio_de_un_pid_de_dominio_solo_vivo() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);

        let errores = e.reconciliar(&HashMap::new(), &vivos_de(42));

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.dominio_marcados(), 1, "sigue enrolado por dominio");
        assert_eq!(e.ips_dominio(42), Some(vec![a]));
        assert!(
            e.motor().quitados_ip.is_empty(),
            "{:?}",
            e.motor().quitados_ip
        );
        assert!(
            e.motor().desforzados.is_empty(),
            "{:?}",
            e.motor().desforzados
        );
    }

    /// El barrido sólo mira la liveness (existencia de `/proc/PID`), no la identidad:
    /// un pid de dominio que figura entre los vivos conserva su M2 aunque el pid haya
    /// sido reciclado por otro uid o ejecutable. Es el costo fail-closed aprobado: la
    /// limpieza del reciclado ocurre por su evento exec, no por el barrido.
    #[test]
    fn reconciliar_conserva_el_dominio_de_un_pid_vivo_aunque_este_reciclado_la_limpieza_va_por_exec(
    ) {
        let (mut e, a) = enforcer_con_m0_y_dominio();

        let errores = e.reconciliar(&HashMap::new(), &vivos_de(42));

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 0, "el corte total baja");
        assert_eq!(e.dominio_marcados(), 1, "el vivo conserva el dominio");
        assert_eq!(e.ips_dominio(42), Some(vec![a]));
        assert!(e.motor().quitados_ip.is_empty());
    }

    /// Líder multihilo zombie: `/proc/PID` existe (está en `vivos`) pero su
    /// ejecutable es ilegible, así que no hay identidad que comparar. Sigue vivo
    /// y conserva su M2 (IPs, forzado del resolvedor y enrolado).
    #[test]
    fn reconciliar_conserva_el_dominio_de_un_lider_multihilo_zombie_sin_ejecutable_legible() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);

        let errores = e.reconciliar(&HashMap::new(), &vivos_de(42));

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.dominio_marcados(), 1, "sigue enrolado por dominio");
        assert_eq!(e.ips_dominio(42), Some(vec![a]));
        assert!(
            e.motor().quitados_ip.is_empty(),
            "{:?}",
            e.motor().quitados_ip
        );
        assert!(
            e.motor().desforzados.is_empty(),
            "{:?}",
            e.motor().desforzados
        );
    }

    /// Ejecutable renombrado o borrado de un proceso vivo: `/proc/PID/exe` cambia de
    /// ruta pero el pid sigue en `vivos`, y el barrido no compara el ejecutable. Conserva
    /// su M2 (mismo criterio de liveness que el líder zombie).
    #[test]
    fn reconciliar_conserva_el_dominio_si_el_ejecutable_fue_renombrado_o_borrado_y_sigue_vivo() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        // Enrolado como `/app`; en `/proc` ahora figuraría como `/app (deleted)`.
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);

        let errores = e.reconciliar(&HashMap::new(), &vivos_de(42));

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.dominio_marcados(), 1);
        assert_eq!(e.ips_dominio(42), Some(vec![a]));
        assert!(e.motor().quitados_ip.is_empty());
        assert!(e.motor().desforzados.is_empty());
    }

    /// No-regresión: un pid de dominio solo que NO figura entre los vivos (no hay
    /// `/proc/PID`) se limpia entero aunque haya otros pids vivos.
    #[test]
    fn reconciliar_limpia_el_dominio_de_un_pid_de_dominio_solo_ausente_de_los_vivos() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);

        let errores = e.reconciliar(&HashMap::new(), &vivos_de(77));

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.dominio_marcados(), 0);
        assert_eq!(e.motor().quitados_ip, vec![(clave(1000, 42), a)]);
        assert_eq!(e.motor().desforzados, vec![clave(1000, 42)]);
    }

    /// Un sobrante vivo SIN enrolado de dominio sólo tiene M0: se baja igual, sin
    /// tocar el mapa de dominio.
    #[test]
    fn reconciliar_un_sobrante_vivo_sin_dominio_solo_baja_el_corte_total() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.bloquear(1000, 42).expect("M0");

        let errores = e.reconciliar(&HashMap::new(), &vivos_de(42));

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 0);
        assert_eq!(e.motor().quitados, vec![clave(1000, 42)]);
        assert_eq!(e.dominio_marcados(), 0);
        assert!(e.motor().quitados_ip.is_empty());
    }

    /// Fail-closed (#146) también en la rama que conserva el dominio: si el
    /// borrado de M0 falla de verdad, el pid sigue marcado y se reintenta.
    #[test]
    fn reconciliar_conservando_dominio_reintenta_si_el_unblock_falla() {
        let motor = MotorFalso {
            falla_al_quitar: Some(error_borrado_real()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.bloquear(1000, 42).expect("M0");
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);
        let vivos = vivos_de(42);

        let errores = e.reconciliar(&HashMap::new(), &vivos);
        assert!(!errores.is_empty(), "el fallo real tiene que subir");
        assert_eq!(e.marcados(), 1, "queda marcado para reintentar");
        assert_eq!(e.dominio_marcados(), 1);

        let errores = e.reconciliar(&HashMap::new(), &vivos);
        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 0);
        assert_eq!(e.dominio_marcados(), 1, "y el dominio se conserva");
    }

    /// Granularidad por binario: la clave lleva el pid, así que lo cortado para un
    /// pid no alcanza a otro del mismo uid. Un pid de otro binario (sin regla) ni
    /// se enrola ni recibe entradas, y reconciliar «por binario» no toca sus pids.
    #[test]
    fn la_ip_cortada_para_un_pid_no_alcanza_a_otro_del_mismo_uid() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let a = ip16(192, 0, 2, 1);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true);
        // Otro pid del mismo uid, de un binario sin regla: no recibe nada.
        e.reconciliar_dominio_pid(1000, 43, "/otro", HashSet::new(), false);
        e.reconciliar_dominio_binario(1000, "/app", set(&[a]), true);

        assert_eq!(e.ips_dominio(43), None, "el pid ajeno no se enrola");
        assert_eq!(
            e.motor().insertados_ip,
            vec![(clave(1000, 42), a)],
            "sólo la clave del pid con la regla; ninguna del otro pid"
        );
        assert_ne!(clave(1000, 42), clave(1000, 43));
    }

    /// La `DomainKey` que escribe el daemon tiene el layout que lee el programa BPF:
    /// el pid de M0 en el offset 0 y la IP en el 8, 24 bytes en total.
    #[test]
    fn la_clave_de_dominio_lleva_el_pid_y_la_ip_en_su_sitio() {
        let k = clave_dominio(clave(1000, 42), ip16(192, 0, 2, 1));
        assert_eq!(std::mem::offset_of!(DomainKey, pid_key), 0);
        assert_eq!(std::mem::offset_of!(DomainKey, ip), 8);
        // SAFETY: `DomainKey` es `repr(C)` y Copy; se leen sus 24 bytes como crudos.
        let bytes: [u8; 24] = unsafe { std::mem::transmute(k) };
        assert_eq!(bytes[..8], clave(1000, 42).to_ne_bytes());
        assert_eq!(bytes[8..12], [192, 0, 2, 1]);
        assert_eq!(bytes[12..], [0u8; 12]);
    }

    /// Fail-closed completo: la IP que no entró al mapa no se anota, y el próximo
    /// reconcile la **reintenta** en vez de darla por cortada.
    #[test]
    fn la_ip_que_no_entro_al_mapa_se_reintenta_en_el_siguiente_reconcile() {
        let motor = MotorFalso {
            falla_al_insertar_ip: Some(error_mapa_lleno()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());
        let a = ip16(192, 0, 2, 1);
        assert_eq!(
            e.reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true)
                .len(),
            1
        );
        assert_eq!(e.ips_dominio(42), Some(vec![]), "no se anotó como cortada");
        assert!(e.motor().insertados_ip.is_empty());

        assert!(e
            .reconciliar_dominio_pid(1000, 42, "/app", set(&[a]), true)
            .is_empty());
        assert_eq!(e.ips_dominio(42), Some(vec![a]));
        assert_eq!(e.motor().insertados_ip, vec![(clave(1000, 42), a)]);
    }

    /// El error de mapa lleno de `bloquear_ip` sube con el mensaje accionable; uno
    /// que no es de mapa lleno no lo menciona.
    #[test]
    fn bloquear_ip_con_el_mapa_lleno_devuelve_error_accionable() {
        let motor = MotorFalso {
            falla_al_insertar_ip: Some(error_mapa_lleno()),
            ..Default::default()
        };
        let mut fw = Firewall::con_motor(motor).unwrap();
        let err = fw
            .bloquear_ip(clave(1000, 42), ip16(192, 0, 2, 1))
            .expect_err("tiene que fallar");
        assert!(err.contains("192.0.2.1"), "{err}");
        assert!(err.contains("DOMAIN_BLOCKED está lleno"), "{err}");
        assert!(err.contains("NO se está aplicando"), "{err}");
    }

    /// Aditivo: en el programa BPF el veredicto es el OR del kill-switch de M0 y del
    /// match por dominio, y el kill-switch sigue saliendo de `BLOCKED` con la misma
    /// clave. Sin reglas `DOMAIN_BLOCKED` está vacío y el OR vale lo que M0.
    #[test]
    fn la_fuente_bpf_combina_m0_y_dominio_con_un_or() {
        let fuente = include_str!("../../../firewall-ebpf/src/main.rs");
        assert!(
            fuente
                .contains("let bloqueado = kill_switch || dominio_bloqueado || resolver_forzado;"),
            "el veredicto dejó de ser kill_switch OR dominio OR forzado del resolvedor"
        );
        assert!(
            fuente.contains("BLOCKED.get(&key)"),
            "el kill-switch de M0 ya no consulta BLOCKED por la clave de pid"
        );
        assert!(
            fuente.contains("DOMAIN_BLOCKED.get(&domain_key)")
                && fuente.contains("pid_key: key,")
                && fuente.contains("ip: dst,"),
            "el match por dominio tiene que usar la clave de pid y el destino del connect"
        );
    }

    /// Los dos lados se desincronizan sin aviso si alguien toca uno solo. Esta
    /// prueba lee la fuente del programa BPF (siempre disponible, a diferencia del
    /// toolchain BPF que necesita la correspondencia del objeto) y exige que la
    /// derivación de la clave y el valor `DENY` sean los de este módulo.
    #[test]
    fn la_fuente_bpf_deriva_la_misma_clave_y_el_mismo_deny() {
        let fuente = include_str!("../../../firewall-ebpf/src/main.rs");
        assert!(
            fuente.contains("let key = ((uid as u64) << 32) | (tgid as u64);"),
            "el programa BPF cambió la derivación de la clave: ya no es (uid << 32 | tgid)"
        );
        assert!(
            fuente.contains(&format!("const DENY: u8 = {DENY};")),
            "el programa BPF y el daemon discrepan en el valor de DENY"
        );
        assert!(
            fuente.contains(&format!("static {MAPA_BLOQUEADOS}: HashMap<u64, u8>")),
            "el mapa del programa BPF ya no se llama «{MAPA_BLOQUEADOS}» o cambió de tipo"
        );
        assert!(
            fuente.contains(&format!("with_max_entries({CAPACIDAD_BLOCKED},")),
            "el tope del mapa BPF y CAPACIDAD_BLOCKED discrepan; el fail-closed \
             del mapa lleno dejaría de corresponder al tope real"
        );
    }

    /// La clave y el mapa del bloqueo por dominio tienen que ser los mismos de los
    /// dos lados: si el programa BPF cambia la forma de `DomainKey` o el nombre/tope
    /// del mapa y el daemon no, el daemon escribiría una clave que el programa no
    /// consulta y el bloqueo por dominio quedaría inerte sin que nada falle.
    #[test]
    fn la_fuente_bpf_define_la_misma_clave_de_dominio_y_el_mismo_mapa() {
        let fuente = include_str!("../../../firewall-ebpf/src/main.rs");
        assert!(
            fuente.contains("struct DomainKey {"),
            "el programa BPF ya no define DomainKey"
        );
        for campo in ["pid_key: u64,", "ip: [u8; 16],"] {
            assert!(
                fuente.contains(campo),
                "DomainKey del programa BPF ya no tiene «{campo}»; se desincronizó del daemon"
            );
        }
        // El orden importa tanto como los campos: `pid_key` antes de `ip`.
        let cuerpo = fuente
            .split("struct DomainKey {")
            .nth(1)
            .and_then(|r| r.split("\n}").next())
            .expect("falta el cuerpo de DomainKey");
        assert!(
            cuerpo.find("pid_key").unwrap_or(usize::MAX) < cuerpo.find("ip:").unwrap_or(0),
            "el orden de DomainKey cambió"
        );
        assert!(
            fuente.contains(&format!("static {MAPA_DOMINIO}: HashMap<DomainKey, u8>")),
            "el mapa del bloqueo por dominio ya no se llama «{MAPA_DOMINIO}» o cambió de tipo"
        );
        assert!(
            fuente.contains(&format!("with_max_entries({CAPACIDAD_DOMINIO},")),
            "el tope de DOMAIN_BLOCKED y CAPACIDAD_DOMINIO discrepan"
        );
        // Y los dos lados miden lo mismo: 24 bytes (u64 + [u8;16], repr(C)).
        assert_eq!(std::mem::size_of::<DomainKey>(), 24);
    }

    // ── Forzar el resolvedor del sistema (M2, PR-C) ───────────────────────────

    /// Enrolar un pid de dominio lo marca en `FORCE_RESOLVER`. Con los resolvedores
    /// aún sin determinar (arranque: `forzar_dns=false`) el bitmask es sólo
    /// `FORCE_DOH`: se bloquea DoH pero NO se corta 53/853 (fail hacia no-romper).
    #[test]
    fn enrolar_un_pid_de_dominio_lo_marca_en_force_resolver_con_solo_doh() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), true);
        assert_eq!(
            e.motor().forzados,
            vec![(clave(1000, 42), FORCE_DOH)],
            "sin resolvedores determinados, sólo DoH"
        );
    }

    /// Al determinar los resolvedores (`forzar_dns=true`), los pids ya enrolados se
    /// re-estampan con `FORCE_DOH | FORCE_DNS`: ahora sí se fuerza 53/853.
    #[test]
    fn determinar_los_resolvedores_reestampa_los_pids_con_dns_y_doh() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), true);
        let resolvedores = set(&[ip16(127, 0, 0, 53)]);
        assert!(e.actualizar_resolvedores(resolvedores, true).is_empty());
        // El último estampado del pid 42 lleva los dos bits.
        assert_eq!(
            e.motor().forzados.last(),
            Some(&(clave(1000, 42), FORCE_DOH | FORCE_DNS))
        );
        assert!(e
            .motor()
            .resolvedores_insertados
            .contains(&ip16(127, 0, 0, 53)));
    }

    /// Un pid enrolado DESPUÉS de determinar los resolvedores ya nace con los dos
    /// bits: el bitmask sale del estado global del enforcer.
    #[test]
    fn un_pid_enrolado_con_resolvedores_ya_determinados_nace_con_dns_y_doh() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.actualizar_resolvedores(set(&[ip16(127, 0, 0, 53)]), true);
        e.reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), true);
        assert_eq!(
            e.motor().forzados,
            vec![(clave(1000, 42), FORCE_DOH | FORCE_DNS)]
        );
    }

    /// Enrolar es idempotente en `FORCE_RESOLVER`: el reconcile repetido del mismo
    /// pid no reescribe el marcador (sólo se estampa al enrolarlo por primera vez).
    #[test]
    fn reconciliar_el_mismo_pid_no_reescribe_el_marcador() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), true);
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[ip16(192, 0, 2, 1)]), true);
        assert_eq!(
            e.motor().forzados.len(),
            1,
            "sólo el primer enrolado estampa"
        );
    }

    /// Perder la regla (binario sin reglas) saca al pid de `FORCE_RESOLVER`.
    #[test]
    fn perder_la_regla_desmarca_el_pid_de_force_resolver() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), true);
        e.reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), false);
        assert_eq!(e.motor().desforzados, vec![clave(1000, 42)]);
    }

    /// Al salir el pid (`limpiar`), también se lo saca de `FORCE_RESOLVER`: una
    /// clave colgada cortaría a un pid reciclado.
    #[test]
    fn limpiar_un_pid_de_dominio_lo_saca_de_force_resolver() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.reconciliar_dominio_pid(1000, 42, "/app", set(&[ip16(192, 0, 2, 1)]), true);
        e.limpiar(42).expect("limpiar");
        assert_eq!(e.motor().desforzados, vec![clave(1000, 42)]);
    }

    /// `actualizar_resolvedores` diffea: una IP que sigue no se reescribe, una nueva
    /// se agrega y la que salió se quita. Y si el bit global no cambia, no re-estampa.
    #[test]
    fn actualizar_resolvedores_diffea_y_no_reestampa_si_el_bit_no_cambia() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), true); // estampa 1 vez
        let a = ip16(127, 0, 0, 53);
        let b = ip16(192, 0, 2, 1);
        e.actualizar_resolvedores(set(&[a, b]), true); // bit pasó a true → re-estampa
        let forzados_tras_true = e.motor().forzados.len();
        // Otro refresco con el bit igual (true) y una IP distinta: diffea las IPs
        // pero NO re-estampa los pids.
        let c = ip16(192, 0, 2, 2);
        e.actualizar_resolvedores(set(&[a, c]), true);
        assert!(e.motor().resolvedores_insertados.contains(&c));
        assert!(e.motor().resolvedores_quitados.contains(&b));
        assert_eq!(
            e.motor().forzados.len(),
            forzados_tras_true,
            "con el bit global sin cambiar no se re-estampan los pids"
        );
    }

    /// Aditivo: un pid sin regla de dominio no entra a `FORCE_RESOLVER` ni al
    /// enrolar ni cuando cambian los resolvedores; su DNS no se toca.
    #[test]
    fn un_pid_sin_regla_de_dominio_nunca_se_fuerza() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), false);
        e.actualizar_resolvedores(set(&[ip16(127, 0, 0, 53)]), true);
        assert!(e.motor().forzados.is_empty(), "no hay pid forzado");
    }

    /// Fail hacia no-romper en caliente: si `resolv.conf` deja de poder leerse
    /// (`forzar_dns` vuelve a `false`), los pids ya forzados se re-estampan sólo con
    /// `FORCE_DOH` y el 53/853 deja de cortarse; el stub sigue permitido.
    #[test]
    fn perder_los_resolvedores_re_estampa_solo_doh_y_deja_el_stub() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        e.reconciliar_dominio_pid(1000, 42, "/app", HashSet::new(), true);
        let (con, f1) = resolver::resolvedores_desde(Some("nameserver 192.0.2.1\n"));
        e.actualizar_resolvedores(con, f1);
        let (sin, f2) = resolver::resolvedores_desde(None);
        e.actualizar_resolvedores(sin, f2);
        assert_eq!(
            e.motor().forzados.last(),
            Some(&(clave(1000, 42), FORCE_DOH))
        );
        assert_eq!(e.motor().resolvedores_quitados, vec![ip16(192, 0, 2, 1)]);
        assert!(!e
            .motor()
            .resolvedores_quitados
            .contains(&ip16(127, 0, 0, 53)));
    }

    /// `poblar_doh` escribe cada IP de la lista en `KNOWN_DOH` a través del motor.
    #[test]
    fn poblar_doh_escribe_cada_ip() {
        let mut e = Enforcer::nuevo(Firewall::con_motor(MotorFalso::default()).unwrap());
        let ips = set(&[ip16(1, 1, 1, 1), ip16(8, 8, 8, 8)]);
        assert!(e.poblar_doh(&ips).is_empty());
        let mut escritas = e.motor().doh_insertados.clone();
        escritas.sort();
        assert_eq!(escritas, vec![ip16(1, 1, 1, 1), ip16(8, 8, 8, 8)]);
    }

    /// Correspondencia con la fuente BPF: el programa define los tres mapas nuevos
    /// con el nombre, tipo y tope que el daemon espera, y los bits `FORCE_DNS`/
    /// `FORCE_DOH` y los puertos coinciden. Si un lado cambia sin el otro, el
    /// forzado quedaría inerte o escribiría un mapa que el programa no consulta.
    #[test]
    fn la_fuente_bpf_define_los_mapas_y_los_bits_del_forzado() {
        let fuente = include_str!("../../../firewall-ebpf/src/main.rs");
        assert!(
            fuente.contains(&format!("static {MAPA_FORZAR}: HashMap<u64, u8>")),
            "el mapa FORCE_RESOLVER cambió de nombre o tipo"
        );
        assert!(
            fuente.contains(&format!(
                "static {MAPA_RESOLVEDORES}: HashMap<[u8; 16], u8>"
            )),
            "el mapa SYSTEM_RESOLVERS cambió de nombre o tipo"
        );
        assert!(
            fuente.contains(&format!("static {MAPA_DOH}: HashMap<[u8; 16], u8>")),
            "el mapa KNOWN_DOH cambió de nombre o tipo"
        );
        assert!(fuente.contains(&format!("with_max_entries({CAPACIDAD_FORZAR},")));
        assert!(fuente.contains(&format!("with_max_entries({CAPACIDAD_RESOLVEDORES},")));
        assert!(fuente.contains(&format!("with_max_entries({CAPACIDAD_DOH},")));
        assert!(
            fuente.contains(&format!("const FORCE_DNS: u8 = {FORCE_DNS};"))
                && fuente.contains(&format!("const FORCE_DOH: u8 = {FORCE_DOH};")),
            "los bits del forzado discrepan entre el programa BPF y el daemon"
        );
        // La decisión del programa es la misma que `resolver::corta_por_resolvedor`:
        // 53/853 miran FORCE_DNS contra SYSTEM_RESOLVERS, 443 mira FORCE_DOH contra
        // KNOWN_DOH.
        assert!(
            fuente.contains("PORT_DNS | PORT_DOT =>")
                && fuente.contains("flags & FORCE_DNS != 0")
                && fuente.contains("SYSTEM_RESOLVERS.get(&dst)")
                && fuente.contains("is_none()"),
            "la rama 53/853 del forzado cambió respecto de corta_por_resolvedor"
        );
        assert!(
            fuente.contains("PORT_DOH =>")
                && fuente.contains("flags & FORCE_DOH != 0")
                && fuente.contains("KNOWN_DOH.get(&dst)")
                && fuente.contains("is_some()"),
            "la rama 443 del forzado cambió respecto de corta_por_resolvedor"
        );
        // Y el veredicto sigue siendo aditivo: OR con el forzado.
        assert!(
            fuente.contains("kill_switch || dominio_bloqueado || resolver_forzado"),
            "el forzado dejó de sumarse al veredicto con un OR"
        );
    }

    /// Sin privilegios la carga no puede salir bien, y tiene que decirlo con un
    /// `Err` accionable en vez de dar un cortafuegos que no filtra nada. Con root
    /// la carga sí puede salir, y eso lo cubre la prueba de integración.
    #[test]
    fn sin_privilegios_la_carga_falla_cerrada_y_con_motivo() {
        // SAFETY: `geteuid` no tiene precondiciones y no falla.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let Err(motivo) = Firewall::load() else {
            panic!("la carga salió bien sin privilegios: el cortafuegos no puede estar activo");
        };
        assert!(
            motivo.contains("CAP_NET_ADMIN"),
            "el error no es accionable (no nombra la capacidad que falta): {motivo}"
        );
    }

    // ── #154 / #152: el barrido juzga por el exe anotado y por liveness fresca ──

    const APP: &str = "/usr/bin/app";
    /// Starttime de prueba de la encarnación marcada.
    const START: u64 = 111;

    fn deseado(pid: u32, uid: u32, exe: &str) -> HashMap<u32, (u32, String, u64)> {
        HashMap::from([(pid, (uid, exe.to_string(), START))])
    }

    /// #154 (caso zombie): un líder multihilo cuyo hilo principal salió sigue vivo (`/proc/PID` existe)
    /// pero `/proc/PID/exe` da ENOENT, así que `identidad_de` devuelve `None`.
    /// A nivel reconcile el pid cae de `deseados` (su exe actual no clasifica) y sólo
    /// el exe anotado al marcarlo lo salva: conserva el corte total, no se le baja.
    #[test]
    fn reconciliar_con_conserva_el_corte_de_un_lider_multihilo_zombie_con_exe_ilegible() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, START).expect("M0");

        // `/proc/PID/exe` ilegible: no hay identidad actual que clasificar
        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |_| Some(START),
            |uid, exe| uid == 2000 && exe == APP,
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1, "el pid vivo y cortado sigue marcado");
        assert!(e.motor().quitados.is_empty(), "{:?}", e.motor().quitados);
    }

    /// #154 (caso borrado): el ejecutable se borró o reemplazó en vivo: `readlink` da
    /// `"/usr/bin/app (deleted)"`, un exe que la política no conoce.
    /// A nivel reconcile el pid cae de `deseados` (su exe actual no clasifica) y sólo
    /// el exe anotado al marcarlo lo salva: conserva el corte total, no se le baja.
    #[test]
    fn reconciliar_con_conserva_el_corte_si_el_ejecutable_fue_borrado_o_reemplazado() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, START).expect("M0");

        // exe actual: "/usr/bin/app (deleted)" (no matchea la política)
        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |_| Some(START),
            |uid, exe| uid == 2000 && exe == APP,
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1, "el pid vivo y cortado sigue marcado");
        assert!(e.motor().quitados.is_empty(), "{:?}", e.motor().quitados);
    }

    /// #154 (caso renombrado): el ejecutable se renombró con `mv` mientras corría: `readlink` da
    /// otra ruta ("/usr/bin/app2"), que la política no corta.
    /// A nivel reconcile el pid cae de `deseados` (su exe actual no clasifica) y sólo
    /// el exe anotado al marcarlo lo salva: conserva el corte total, no se le baja.
    #[test]
    fn reconciliar_con_conserva_el_corte_si_el_ejecutable_fue_renombrado_in_place() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, START).expect("M0");

        // exe actual: "/usr/bin/app2" (otra ruta, no cortada)
        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |_| Some(START),
            |uid, exe| uid == 2000 && exe == APP,
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1, "el pid vivo y cortado sigue marcado");
        assert!(e.motor().quitados.is_empty(), "{:?}", e.motor().quitados);
    }

    /// Borde de la guarda de #154 (no es roja sin el fix: pasa también con el código
    /// viejo): si el exe anotado YA NO está cortado —el usuario apagó el switch del
    /// programa—, el corte baja. Evita que la guarda «conserve siempre».
    #[test]
    fn reconciliar_con_baja_el_corte_si_el_exe_anotado_ya_no_esta_cortado() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, START).expect("M0");

        let errores = e.reconcile_with(&HashMap::new(), |p| p == 42, |_| Some(START), |_, _| false);

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 0);
        assert_eq!(e.motor().quitados, vec![clave(2000, 42)]);
    }

    /// #154: la guarda no conserva a un pid que ya no vive aunque su exe siga
    /// cortado: ese se limpia (su Exit no llegó) y no deja la clave colgada.
    #[test]
    fn reconciliar_con_limpia_un_pid_muerto_aunque_su_exe_siga_cortado() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, START).expect("M0");

        let errores = e.reconcile_with(&HashMap::new(), |_| false, |_| Some(START), |_, _| true);

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 0);
        assert_eq!(e.motor().quitados, vec![clave(2000, 42)]);
    }

    /// Identidad por `(uid, pid)`: la política se consulta con el uid con que se
    /// marcó. Un pid marcado bajo otro uid que el cortado no se conserva por el
    /// hecho de que el MISMO exe esté cortado para otro usuario.
    #[test]
    fn reconciliar_con_consulta_la_politica_con_el_uid_anotado_no_con_otro() {
        let mut e = enforcer_falso();
        e.block_with_identity(3000, 42, APP, START).expect("M0");

        // Sólo el uid 2000 tiene APP cortado; el pid está marcado bajo el 3000.
        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |_| Some(START),
            |uid, exe| uid == 2000 && exe == APP,
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(
            e.marcados(),
            0,
            "bajo el uid 3000 el programa no está cortado"
        );
        assert_eq!(e.motor().quitados, vec![clave(3000, 42)]);
    }

    /// Conservar un pid no frena la limpieza de otro: el sobrante cuyo exe ya no
    /// está cortado baja aunque su vecino se conserve.
    #[test]
    fn reconciliar_con_conserva_solo_al_pid_cuyo_exe_sigue_cortado() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, START).expect("M0");
        e.block_with_identity(2000, 43, "/usr/bin/otro", START)
            .expect("M0");

        let errores = e.reconcile_with(
            &HashMap::new(),
            |_| true,
            |_| Some(START),
            |_, exe| exe == APP,
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1);
        assert_eq!(e.motor().quitados, vec![clave(2000, 43)]);
    }

    /// #152 escenario 2: un deseado de la foto que murió antes de aplicarla (su
    /// `Exit` ya lo limpió) no se re-marca: re-marcarlo dejaría una clave M0 colgada
    /// que podría cortarle la red a otro proceso que recicle el pid.
    #[test]
    fn reconciliar_con_no_remarca_un_deseado_que_murio_entre_la_foto_y_la_aplicacion() {
        let mut e = enforcer_falso();

        let errores = e.reconcile_with(
            &deseado(42, 2000, APP),
            |_| false,
            |_| Some(START),
            |_, _| true,
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 0, "no queda marcado");
        assert!(
            e.motor().insertados.is_empty(),
            "{:?}",
            e.motor().insertados
        );
    }

    /// Contraparte de la anterior: el deseado que sí vive se marca, con el exe de
    /// la foto anotado (después el barrido lo juzga por él).
    #[test]
    fn reconciliar_con_marca_un_deseado_vivo_y_anota_su_exe() {
        let mut e = enforcer_falso();

        let errores = e.reconcile_with(
            &deseado(42, 2000, APP),
            |p| p == 42,
            |_| Some(START),
            |_, _| false,
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1);
        assert_eq!(e.motor().insertados, vec![(clave(2000, 42), DENY)]);
        // Anotado: un segundo barrido sin deseados lo conserva por ese exe.
        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |_| Some(START),
            |_, exe| exe == APP,
        );
        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1);
    }

    /// #152: un pid ausente de la foto pero vivo y cortado ahora (un handler lo
    /// marcó después de la foto) conserva su M0; con la liveness de la foto, que no
    /// lo tenía, el barrido se lo habría bajado.
    #[test]
    fn reconciliar_con_conserva_un_pid_marcado_por_un_handler_despues_de_la_foto() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 99, APP, START).expect("M0");

        let errores = e.reconcile_with(&HashMap::new(), |p| p == 99, |_| Some(START), |_, _| true);

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1);
        assert!(e.motor().quitados.is_empty(), "{:?}", e.motor().quitados);
    }

    // ── #158: tick periódico de reconcile para cortes fallidos ambiguos ────────

    /// #158: el predicado que gobierna el tick periódico. Es `false` sin cortes
    /// fallidos (no se barre `/proc` de gusto), `true` cuando un `block` falló por
    /// mapa lleno, y `false` otra vez cuando el corte se re-aplicó.
    #[test]
    fn hay_cortes_fallidos_sigue_al_corte_deseado_que_no_entro_al_mapa() {
        let mut e = enforcer_falso();
        assert!(!e.hay_cortes_fallidos(), "sin cortes fallidos no hay tick");

        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        assert!(e.bloquear(2000, 42).is_err());
        assert!(e.hay_cortes_fallidos(), "el block falló por mapa lleno");

        // El mapa se recuperó: el reintento re-aplica el corte inequívoco.
        let errores = e.reintentar_pendientes_m0();
        assert!(errores.is_empty(), "{errores:?}");
        assert!(!e.hay_cortes_fallidos(), "el corte ya está aplicado");
        assert_eq!(e.marcados.get(&42), Some(&2000));
    }

    /// Starttime de la encarnación VIEJA del pid 42 (la de uid 2000): distinto del
    /// `START` del proceso vivo, así el reciclaje del pid es detectable.
    const START_VIEJO: u64 = 100;

    /// Arma el escenario de #158: el pid 42 quedó marcado bajo 1000 (proceso que
    /// salió sin su `Exit`), el kernel lo reciclo para uno de uid 2000 y su `block`
    /// falló por mapa lleno, así que `(2000, 42)` está en `cortes_fallidos`. Como en
    /// producción, la entrada fallida lleva la identidad REAL con que se intentó el
    /// corte (exe + starttime de la encarnación 2000, `START_VIEJO`), no una vacía.
    fn enforcer_con_corte_ambiguo_del_pid_42() -> Enforcer<MotorFalso> {
        let mut e = enforcer_falso();
        e.block_with_identity(1000, 42, APP, START)
            .expect("marcador viejo");
        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        assert!(
            e.block_with_identity(2000, 42, APP, START_VIEJO).is_err(),
            "mapa lleno"
        );
        assert_eq!(e.marcados.get(&42), Some(&1000));
        assert_eq!(e.cortes_fallidos(), 1);
        e
    }

    /// #158 (a): con el mapa ya recuperado, el reintento acotado DIFIERE el corte
    /// ambiguo —el pid sigue marcado bajo otro uid—: no pisa nada, y por eso
    /// `hay_cortes_fallidos` sigue en `true` y el tick periódico tiene trabajo.
    #[test]
    fn el_reintento_acotado_difiere_el_corte_ambiguo_y_el_tick_lo_ve_pendiente() {
        let mut e = enforcer_con_corte_ambiguo_del_pid_42();
        let insertados_antes = e.motor().insertados.len();

        let errores = e.reintentar_pendientes_m0();

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.cortes_fallidos(), 1, "el corte ambiguo sigue pendiente");
        assert!(e.hay_cortes_fallidos(), "el tick periódico debe dispararse");
        assert_eq!(e.marcados.get(&42), Some(&1000), "no se pisa el marcador");
        assert_eq!(e.motor().insertados.len(), insertados_antes);
        assert!(!e.motor().insertados.contains(&(clave(2000, 42), DENY)));
    }

    /// #158 (b): lo que hace el tick, un reconcile con `deseados` fresco, re-aplica
    /// el corte de la identidad viva (2000), limpia el fallido y borra la clave del
    /// dueño viejo (1000) para que no quede cortando de más.
    #[test]
    fn el_reconcile_del_tick_reaplica_el_corte_salteado_con_la_identidad_viva() {
        let mut e = enforcer_con_corte_ambiguo_del_pid_42();

        let errores = e.reconcile_with(
            &deseado(42, 2000, APP),
            |p| p == 42,
            |_| Some(START),
            |_, _| false,
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert!(
            e.motor().insertados.contains(&(clave(2000, 42), DENY)),
            "el corte de 2000 se aplicó: {:?}",
            e.motor().insertados
        );
        assert_eq!(e.marcados.get(&42), Some(&2000));
        assert!(!e.hay_cortes_fallidos());
        assert!(
            e.motor().quitados.contains(&clave(1000, 42)),
            "la clave vieja se baja: {:?}",
            e.motor().quitados
        );
        assert_eq!((e.cortes_fallidos(), e.limpiezas_pendientes()), (0, 0));
    }

    /// #158, espejo (seguridad): el corte vivo-deseado es el de 1000 (marcado) y la
    /// entrada fallida `(2000, 42)` es la stale. El reconcile del tick CONSERVA el
    /// corte de 1000 —no lo baja ni lo re-marca con 2000— y drena la stale.
    #[test]
    fn el_reconcile_del_tick_no_pisa_el_corte_vivo_cuando_la_fallida_es_la_vieja() {
        let mut e = enforcer_con_corte_ambiguo_del_pid_42();

        let errores = e.reconcile_with(
            &deseado(42, 1000, APP),
            |p| p == 42,
            |_| Some(START),
            |_, _| true,
        );

        // La stale (2000, START_VIEJO) se drena por RECICLAJE: el starttime vivo del
        // pid (START) no es el de esa encarnación, aunque la política siga cortando.
        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados.get(&42), Some(&1000), "el corte vivo sigue");
        assert!(
            !e.motor().quitados.contains(&clave(1000, 42)),
            "no se baja el corte vivo: {:?}",
            e.motor().quitados
        );
        assert!(
            !e.motor().insertados.contains(&(clave(2000, 42), DENY)),
            "no se re-marca con la identidad vieja: {:?}",
            e.motor().insertados
        );
        assert!(!e.hay_cortes_fallidos(), "la fallida stale se drena");
    }

    /// Exe que la política YA NO corta: el del marcador stale del pid 42 bajo 1000.
    const OTRO_EXE: &str = "/usr/bin/otro";

    /// F1 de #162: el pid 42 tiene un marcador STALE bajo 1000 (`OTRO_EXE`, starttime
    /// viejo; su `Exit` se perdió) y, además, un corte fallido VIVO bajo 2000 (`APP`,
    /// `START`, la encarnación actual que la política sigue cortando).
    fn enforcer_con_marcador_stale_y_corte_fallido_vivo_del_pid_42() -> Enforcer<MotorFalso> {
        let mut e = enforcer_falso();
        e.block_with_identity(1000, 42, OTRO_EXE, START_VIEJO)
            .expect("marcador stale");
        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        assert!(
            e.block_with_identity(2000, 42, APP, START).is_err(),
            "mapa lleno"
        );
        assert_eq!(e.marcados.get(&42), Some(&1000));
        assert_eq!(e.cortes_fallidos(), 1);
        e
    }

    /// F1 de #162 (CWE-636): el barrido de sobrantes baja el marcador stale de 1000
    /// SIN drenar el corte fallido vivo de 2000. Si lo drenara, antes de que la
    /// guarda de conservación lo vea, el `unblock` de una clave ausente cuenta como
    /// éxito y el corte deseado de un proceso vivo se perdería para siempre.
    #[test]
    fn el_reconcile_del_tick_conserva_el_corte_fallido_vivo_cuando_el_marcador_es_stale() {
        let mut e = enforcer_con_marcador_stale_y_corte_fallido_vivo_del_pid_42();

        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |_| Some(START),
            |uid, exe| (uid, exe) == (2000, APP),
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert!(
            e.hay_cortes_fallidos(),
            "el corte vivo denegado se conserva"
        );
        assert_eq!(e.cortes_fallidos(), 1);
        assert!(
            !e.motor().quitados.contains(&clave(2000, 42)),
            "no se baja la clave del corte vivo: {:?}",
            e.motor().quitados
        );
        assert!(
            e.motor().quitados.contains(&clave(1000, 42)),
            "el marcador stale sí se limpia: {:?}",
            e.motor().quitados
        );

        // Recuperado el mapa, el reintento re-aplica el corte conservado.
        e.firewall.motor.falla_al_insertar = None;
        let errores = e.reintentar_pendientes_m0();
        assert!(errores.is_empty(), "{errores:?}");
        assert!(
            e.motor().insertados.contains(&(clave(2000, 42), DENY)),
            "el corte de 2000 se re-aplicó: {:?}",
            e.motor().insertados
        );
        assert!(!e.hay_cortes_fallidos());
    }

    // ── #158 / CodeRabbit en #162: la conservación del corte fallido vivo ──────

    /// Un corte `(2000, 42)` cuyo `block` falló con la identidad REAL (`APP`, `START`)
    /// y el pid ausente de `deseados` (exe ilegible: no se lo pudo poner ahí).
    fn enforcer_con_corte_fallido_de_exe_ilegible() -> Enforcer<MotorFalso> {
        let mut e = enforcer_falso();
        e.firewall.motor.falla_al_insertar = Some(error_mapa_lleno());
        assert!(e.block_with_identity(2000, 42, APP, START).is_err());
        assert_eq!(e.cortes_fallidos(), 1);
        e
    }

    /// Escenario A (el fail-open que se cierra): pid VIVO, no reciclado, cuyo exe
    /// anotado la política todavía corta y que no está en `deseados`. El reconcile
    /// CONSERVA la entrada —no la drena ni baja su clave—, así el reintento la
    /// re-aplica cuando el mapa se recupera.
    #[test]
    fn el_reconcile_conserva_el_corte_fallido_de_un_proceso_vivo_con_exe_ilegible() {
        let mut e = enforcer_con_corte_fallido_de_exe_ilegible();

        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |_| Some(START),
            |uid, exe| (uid, exe) == (2000, APP),
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert!(e.hay_cortes_fallidos(), "la entrada se conserva");
        assert_eq!(e.cortes_fallidos(), 1);
        assert!(
            e.motor().quitados.is_empty(),
            "no se toca el mapa: {:?}",
            e.motor().quitados
        );

        // El mapa se recuperó: el reintento re-aplica el corte, y ya no queda pendiente.
        let errores = e.reintentar_pendientes_m0();
        assert!(errores.is_empty(), "{errores:?}");
        assert!(e.motor().insertados.contains(&(clave(2000, 42), DENY)));
        assert!(!e.hay_cortes_fallidos());
    }

    /// Escenario A, contraparte: la conservación es condicional. Pid muerto,
    /// reciclado (starttime vivo distinto del anotado) o liberado por la política:
    /// la entrada se DRENA (se baja la clave y se la olvida).
    #[test]
    fn el_reconcile_drena_el_corte_fallido_si_el_pid_murio() {
        let mut e = enforcer_con_corte_fallido_de_exe_ilegible();
        let errores = e.reconcile_with(&HashMap::new(), |_| false, |_| None, |_, _| true);
        assert!(errores.is_empty(), "{errores:?}");
        assert!(!e.hay_cortes_fallidos(), "pid muerto: se drena");
        assert!(e.motor().quitados.contains(&clave(2000, 42)));
    }

    #[test]
    fn el_reconcile_drena_el_corte_fallido_si_el_pid_fue_reciclado() {
        let mut e = enforcer_con_corte_fallido_de_exe_ilegible();
        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |_| Some(START + 1),
            |_, _| true,
        );
        assert!(errores.is_empty(), "{errores:?}");
        assert!(!e.hay_cortes_fallidos(), "starttime distinto: se drena");
        assert!(e.motor().quitados.contains(&clave(2000, 42)));
    }

    #[test]
    fn el_reconcile_drena_el_corte_fallido_si_la_politica_lo_libero() {
        let mut e = enforcer_con_corte_fallido_de_exe_ilegible();
        let errores = e.reconcile_with(&HashMap::new(), |p| p == 42, |_| Some(START), |_, _| false);
        assert!(errores.is_empty(), "{errores:?}");
        assert!(!e.hay_cortes_fallidos(), "política liberó: se drena");
        assert!(e.motor().quitados.contains(&clave(2000, 42)));
    }

    /// Hallazgo de CodeRabbit en #162: si la guarda RECHAZA la entrada (la política
    /// la liberó) pero el `unblock` falla de verdad, la entrada pasa a la cola de
    /// SÓLO BORRADO, no se queda en la de re-bloqueo; si no, el reintento acotado
    /// re-aplicaría una denegación que la política ya levantó.
    #[test]
    fn el_corte_liberado_cuyo_borrado_falla_no_se_re_bloquea_en_el_reintento() {
        let mut e = enforcer_con_corte_fallido_de_exe_ilegible();
        e.firewall.motor.falla_al_quitar = Some(error_borrado_real());

        let errores = e.reconcile_with(&HashMap::new(), |p| p == 42, |_| Some(START), |_, _| false);

        assert!(!errores.is_empty(), "el error real del borrado sube");
        assert_eq!(e.cortes_fallidos(), 0, "salió de la cola de re-bloqueo");
        assert_eq!(e.limpiezas_pendientes(), 1, "entró a la de sólo borrado");

        // El borrado ya funciona: el reintento sólo borra, no vuelve a cortar.
        let errores = e.reintentar_pendientes_m0();
        assert!(errores.is_empty(), "{errores:?}");
        assert!(
            !e.motor().insertados.contains(&(clave(2000, 42), DENY)),
            "no se re-bloquea lo que la política liberó"
        );
        assert_eq!(e.limpiezas_pendientes(), 0, "el borrado se completó");
    }

    /// Escenario B: el reintento acotado re-marca con la identidad REAL guardada,
    /// no con un placeholder vacío; sin eso la guarda de sobrantes (#154) no
    /// reconocería al pid por su exe anotado.
    #[test]
    fn el_reintento_re_marca_el_corte_fallido_con_su_identidad_real() {
        let mut e = enforcer_con_corte_fallido_de_exe_ilegible();

        let errores = e.reintentar_pendientes_m0();

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados.get(&42), Some(&2000));
        assert_eq!(
            e.marked_identity_of(42),
            Some((APP.to_string(), START)),
            "la identidad anotada es la real, no la vacía"
        );
    }

    // ── #154 F2: reciclaje del pid (starttime) ─────────────────────────────────

    /// Corta `APP` para el uid 2000: la política viva de las pruebas de F2.
    fn cuts_app(uid: u32, exe: &str) -> bool {
        uid == 2000 && exe == APP
    }

    /// #154 F2: el pid marcado salió con su `Exit` perdido y el kernel reusó el
    /// número para otro proceso. El starttime vivo (222) difiere del anotado (111):
    /// se prueba el reciclaje, no se conserva el corte del dueño viejo y el barrido
    /// vuelve a su auto-curado (si no, el proceso inocente quedaría sin red).
    #[test]
    fn reconciliar_con_baja_el_corte_de_un_pid_reciclado_por_otro_proceso() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, 111).expect("M0");

        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |p| (p == 42).then_some(222),
            cuts_app,
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 0, "el pid reciclado no hereda el corte viejo");
        assert_eq!(e.motor().quitados, vec![clave(2000, 42)]);
    }

    /// Borde de F2: mismo starttime = misma encarnación: se conserva el corte.
    #[test]
    fn reconciliar_con_conserva_el_corte_si_el_starttime_vivo_es_el_anotado() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, 111).expect("M0");

        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |p| (p == 42).then_some(111),
            cuts_app,
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1);
        assert!(e.motor().quitados.is_empty(), "{:?}", e.motor().quitados);
    }

    /// Borde de F2 (fail-closed): si el starttime vivo no se puede leer, no se
    /// prueba el reciclaje y se conserva el corte.
    #[test]
    fn reconciliar_con_conserva_el_corte_si_el_starttime_vivo_es_ilegible() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, 111).expect("M0");

        let errores = e.reconcile_with(&HashMap::new(), |p| p == 42, |_| None, cuts_app);

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1);
        assert!(e.motor().quitados.is_empty(), "{:?}", e.motor().quitados);
    }

    /// Borde de F2: un starttime anotado `0` es «desconocido» y nunca prueba
    /// reciclaje, aunque el vivo sea distinto.
    #[test]
    fn reconciliar_con_un_starttime_anotado_desconocido_nunca_cuenta_como_reciclaje() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, 0).expect("M0");

        let errores = e.reconcile_with(&HashMap::new(), |p| p == 42, |_| Some(999), cuts_app);

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1);
        assert!(e.motor().quitados.is_empty(), "{:?}", e.motor().quitados);
    }

    // ── #154 F1: el refresh de identidad del `else` de deseados ────────────────

    /// F1: el reintento periódico marca con identidad vacía (`bloquear`). Cuando el
    /// pid vuelve a aparecer deseado bajo el mismo uid, la foto refresca esa
    /// identidad; si no, el `""` quedaría pegado y el siguiente barrido, con el pid
    /// fuera de la foto, no reconocería su programa cortado y le bajaría el M0.
    #[test]
    fn reconciliar_con_refresca_la_identidad_vacia_del_reintento_periodico() {
        let mut e = enforcer_falso();
        e.bloquear(2000, 42).expect("M0 con identidad vacía");
        assert_eq!(e.marked_identity_of(42), Some((String::new(), 0)));

        let errores =
            e.reconcile_with(&deseado(42, 2000, APP), |_| true, |_| Some(START), cuts_app);
        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marked_identity_of(42), Some((APP.to_string(), START)));

        let errores = e.reconcile_with(&HashMap::new(), |_| true, |_| Some(START), cuts_app);
        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1, "la identidad refrescada conserva el corte");
    }

    /// El refresh no pisa una identidad buena con el placeholder vacío de las
    /// pruebas/atajos (foto con exe `""`).
    #[test]
    fn reconciliar_con_no_pisa_una_identidad_real_con_un_exe_vacio() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, START).expect("M0");

        let errores = e.reconcile_with(&deseado(42, 2000, ""), |_| true, |_| Some(START), cuts_app);

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marked_identity_of(42), Some((APP.to_string(), START)));
    }

    /// El refresh con una foto que no pudo leer el starttime (`0`) no degrada un
    /// starttime bueno ya anotado: degradarlo a `0` apagaría la detección de
    /// reciclaje de ese pid.
    #[test]
    fn reconciliar_con_el_refresco_con_arranque_cero_conserva_el_starttime_bueno() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, 111).expect("M0");
        let deseados = HashMap::from([(42, (2000, APP.to_string(), 0))]);

        let errores = e.reconcile_with(&deseados, |_| true, |_| Some(111), cuts_app);

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marked_identity_of(42), Some((APP.to_string(), 111)));
    }

    /// Un pid reciclado que SÍ figura en la foto de deseados (mismo uid) no baja el
    /// corte: el refresco deja la identidad nueva.
    #[test]
    fn reconciliar_con_un_pid_reciclado_que_sigue_deseado_refresca_la_identidad_y_no_baja_el_corte()
    {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, 111).expect("M0");
        let deseados = HashMap::from([(42, (2000, "/appnuevo".to_string(), 222))]);

        let errores = e.reconcile_with(
            &deseados,
            |_| true,
            |_| Some(222),
            |uid, exe| uid == 2000 && (exe == APP || exe == "/appnuevo"),
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1, "está deseado: el corte no se baja");
        assert_eq!(
            e.marked_identity_of(42),
            Some(("/appnuevo".to_string(), 222))
        );
    }

    /// Una foto vieja (tomada antes de un reciclaje) no pisa la identidad fresca que
    /// un handler anotó para el pid vivo: el starttime vivo (222) difiere del de la
    /// entrada (111), así que esa entrada es de una encarnación muerta.
    #[test]
    fn reconciliar_con_una_foto_vieja_no_pisa_la_identidad_fresca_del_pid_reciclado() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, "/appnuevo", 222)
            .expect("M0");
        let foto_vieja = HashMap::from([(42, (2000, "/appviejo".to_string(), 111))]);

        let errores = e.reconcile_with(
            &foto_vieja,
            |_| true,
            |_| Some(222),
            |uid, exe| uid == 2000 && (exe == "/appviejo" || exe == "/appnuevo"),
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(
            e.marked_identity_of(42),
            Some(("/appnuevo".to_string(), 222)),
            "la foto de la encarnación muerta no refresca la identidad"
        );
    }

    /// Fail-open end-to-end: tras una foto vieja, el pid pierde su exe legible y el
    /// barrido de sobrantes debe conservar el corte válido. Sin la guarda de frescura
    /// la foto pisaba la identidad con `("/appviejo", 111)`, sobrantes veía 222 != 111,
    /// lo tomaba por reciclado y le bajaba el corte a un proceso que seguía cortado.
    #[test]
    fn reconciliar_con_una_foto_vieja_no_baja_el_corte_valido_en_el_barrido_siguiente() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, "/appnuevo", 222)
            .expect("M0");
        assert_eq!(e.marcados(), 1);
        let corta_ambas =
            |uid: u32, exe: &str| uid == 2000 && (exe == "/appviejo" || exe == "/appnuevo");

        let foto_vieja = HashMap::from([(42, (2000, "/appviejo".to_string(), 111))]);
        let errores = e.reconcile_with(&foto_vieja, |_| true, |_| Some(222), corta_ambas);
        assert!(errores.is_empty(), "{errores:?}");

        // El pid ya no clasifica (exe ilegible): sólo la identidad anotada lo salva.
        let errores = e.reconcile_with(
            &HashMap::new(),
            |p| p == 42,
            |_| Some(222),
            |uid, exe| uid == 2000 && exe == "/appnuevo",
        );

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 1, "el corte válido se conserva");
    }

    /// Tras bajar el corte de un pid reciclado no quedan limpiezas pendientes ni
    /// marcados sobrantes.
    #[test]
    fn reconciliar_con_bajar_el_corte_de_un_pid_reciclado_no_deja_limpiezas_pendientes() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, 111).expect("M0");

        let errores = e.reconcile_with(&HashMap::new(), |p| p == 42, |_| Some(222), cuts_app);

        assert!(errores.is_empty(), "{errores:?}");
        assert_eq!(e.marcados(), 0);
        assert_eq!(e.limpiezas_pendientes(), 0);
    }

    // ── lockstep de `marked_identities` con `marcados` ────────────────────────────

    #[test]
    fn limpiar_borra_la_identidad_anotada() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, START).expect("M0");
        assert_eq!(e.marked_identity_of(42), Some((APP.to_string(), START)));

        e.limpiar(42).expect("limpiar");

        assert_eq!(e.marcados(), 0);
        assert_eq!(e.marked_identity_of(42), None, "no queda identidad vieja");
        // Y re-marcar con el atajo no hereda la anterior.
        e.bloquear(2000, 42).expect("M0");
        assert_eq!(e.marked_identity_of(42), Some((String::new(), 0)));
    }

    #[test]
    fn desmarcar_el_kill_switch_borra_la_identidad_anotada() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, START).expect("M0");

        e.desmarcar_kill_switch(42).expect("desmarcar");

        assert_eq!(e.marcados(), 0);
        assert_eq!(e.marked_identity_of(42), None);
    }

    #[test]
    fn re_marcar_el_mismo_pid_sobreescribe_la_identidad() {
        let mut e = enforcer_falso();
        e.block_with_identity(2000, 42, APP, 111).expect("M0");
        e.block_with_identity(2000, 42, "/usr/bin/otro", 222)
            .expect("M0");

        assert_eq!(e.marcados(), 1);
        assert_eq!(
            e.marked_identity_of(42),
            Some(("/usr/bin/otro".to_string(), 222))
        );
    }

    #[test]
    fn un_bloqueo_fallido_no_anota_identidad() {
        let motor = MotorFalso {
            falla_al_insertar: Some(error_mapa_lleno()),
            ..Default::default()
        };
        let mut e = Enforcer::nuevo(Firewall::con_motor(motor).unwrap());

        assert!(e.block_with_identity(2000, 42, APP, START).is_err());

        assert_eq!(e.marcados(), 0);
        assert_eq!(e.marked_identity_of(42), None, "sin marca no hay identidad");
    }
}
