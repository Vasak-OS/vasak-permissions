//! The VasakOS permission service.
//!
//! Answers one question — "may this program use this?" — for cameras,
//! microphones, screen capture and the user's online accounts alike, and
//! remembers what the person answered.
//!
//! It runs as root on the system bus for two reasons that admit no
//! alternative: identifying a caller means reading `/proc/<pid>/exe` of a
//! process that is not ours, and the stored answers have to live somewhere the
//! user's own programs cannot rewrite. A service inside the session could do
//! neither, which is exactly why the online-accounts list it replaces was
//! decorative — anyone could edit the file and grant themselves anything.

mod agent;
mod audit;
mod auditnl;
mod excepcion;
// El cortafuegos por aplicación (M0 del #93): carga el programa BPF, lo adjunta
// al cgroup raíz y marca/desmarca pids desde la política. La capa de política
// (`firewall::enrolar`) lo cablea al conector de procesos y a `SetPermission`.
mod firewall;
mod identity;
mod local;
mod policy;
mod polkit;
mod procesos;
mod throttle;

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::Mutex;
use zbus::fdo::{DBusProxy, Error as FdoError};
use zbus::message::Header;
use zbus::names::BusName;
use zbus::object_server::SignalEmitter;
use zbus::{interface, Connection};

use agent::{AgentRegistry, SharedAgents};
use identity::PinnedCaller;
use policy::PolicyStore;
use throttle::{NoticeThrottle, PromptThrottle, ReaskThrottle};
use vasak_permissions_protocol::{
    Decision, PermissionRequest, Resource, SERVICE_INTERFACE, SERVICE_NAME, SERVICE_PATH,
};

struct PermissionService {
    store: PolicyStore,
    /// Dónde viven los perfiles de excepción de AppArmor: `/etc/apparmor.d` en
    /// producción. Inyectable igual que `store`, para poder dirigir la
    /// reconciliación del perfil a un directorio de prueba y ejercitar el camino
    /// que lo aplica, lo lee y lo deshace sin tocar el `/etc/apparmor.d` real ni
    /// exigir root. Todas las operaciones sobre el perfil pasan por acá, así que
    /// aplicar y deshacer miran siempre el mismo lugar.
    apparmor_dir: std::path::PathBuf,
    /// El binario que carga y descarga perfiles: `apparmor_parser` en
    /// producción. Inyectable junto con `apparmor_dir` para que las pruebas
    /// usen un stub determinista (`/bin/true`, `/bin/false`) en vez de depender
    /// del `apparmor_parser` del sistema, que puede no estar o portarse distinto
    /// según el entorno. No cambia el comportamiento de producción.
    apparmor_parser: std::path::PathBuf,
    agents: SharedAgents,
    /// Serialises the read-modify-write of a policy file. Two programs asking
    /// at the same moment would otherwise each load the file, record their own
    /// answer and write it back, and whichever finished last would erase the
    /// other's decision.
    write_lock: Arc<Mutex<()>>,
    /// Ceiling on how many dialogs a person can be shown at once.
    throttle: Arc<Mutex<PromptThrottle>>,
    /// Cada cuánto se repite el aviso de un mismo bloqueo.
    ///
    /// Hace falta porque quien hace cumplir un permiso pregunta **por cada
    /// conexión**: un navegador que abre tres a PipeWire consultaría tres veces
    /// por lo mismo antes de que la primera quede anotada.
    notices: Arc<Mutex<NoticeThrottle>>,
    /// Cada cuánto una aplicación puede volver a pedirse a sí misma un permiso.
    ///
    /// `RequestAgain` no pasa por polkit a propósito —el sentido es que la
    /// aplicación se re-pida sola—, así que este techo es lo que impide que se
    /// convierta en una forma de reabrir el diálogo hasta cansar a la persona.
    reask: Arc<Mutex<ReaskThrottle>>,
    /// Lo que algún perfil ajeno bloqueó y todavía nadie decidió.
    ///
    /// Va acá y no en la política porque es otra cosa: la política guarda
    /// decisiones sobre recursos con nombre, y esto es una lista de hechos —tal
    /// perfil no dejó abrir tal ruta— que existe hasta que alguien la resuelve.
    pendientes: crate::local::Pendientes,
    /// El cortafuegos por aplicación, compartido con el conector de procesos.
    /// `None` si no se pudo cargar (ya se avisó ruidoso al arrancar).
    /// `SetPermission(network)` lo usa para resincronizar los pids vivos al
    /// cambiar el switch.
    enforcer: firewall::enrolar::EnforcerCompartido,
    /// El conjunto de red cortada por uid, también compartido con el conector.
    /// `SetPermission(network)` lo actualiza para que los `exec` futuros vean el
    /// cambio sin releer el disco.
    red: firewall::enrolar::RedCortada,
    /// Serializa los barridos de pids vivos. Es el mismo candado que llevan el
    /// contexto del conector y el del barrido inicial: se crea una vez y se clona
    /// en todos, para que un barrido en vivo (`resincronizar_red_viva`) y el
    /// barrido del arranque —que puede seguir corriendo cuando el bus ya atiende—
    /// no saquen su foto de `/proc` en un orden y la apliquen en el opuesto
    /// (#142). `contexto_cortafuegos` lo clona en cada contexto que arma.
    barrido: firewall::enrolar::BarridoCompartido,
    /// El mapa de conexiones en vivo (M1 del #93), compartido con el lector del
    /// ring buffer. Observacional y **sólo en memoria**: `ListConnections` sirve
    /// la foto filtrada por uid y nada se persiste. Queda vacío si el cortafuegos
    /// no se cargó (el lector no se lanza).
    modelo: firewall::conexiones::ModeloCompartido,
    /// La política de bloqueo por dominio en memoria (M2 del #93): `uid → binary →
    /// {dominios}`, compartida con el conector de procesos y el snoop de DNS.
    /// `SetDomainRule` la actualiza para que los `exec` y las respuestas de DNS
    /// futuras vean el cambio sin releer el disco.
    dominios: firewall::dominio::DominiosBloqueados,
    /// El snoop de DNS (M2): `(uid, IP) → dominio`. De acá salen las IPs que el
    /// bloqueo por dominio corta. Compartido con el hilo del snoop, que lo puebla,
    /// y con la resincronización de `SetDomainRule`, que lo lee.
    dns: firewall::dns::ModeloDnsCompartido,
    /// El log persistente de bloqueos del cortafuegos (M3 del #93): opt-in, apagado
    /// por omisión. Lo comparte con el lector del ring buffer, que agrega los
    /// bloqueos cuando está prendido. `SetFirewallLogging` prende/apaga (el flag en
    /// memoria y el persistido), `ReadFirewallLog` lee lo del uid del llamante y
    /// `ClearFirewallLog` lo borra.
    log: firewall::registro::FirewallLogCompartido,
    /// Generación de la decisión de cada `(uid, ejecutable, recurso)` (#133). Un
    /// diálogo abierto guarda la generación que había al abrirse; si cambió cuando
    /// la respuesta vuelve, un reset de Configuración corrió en el medio y esa
    /// respuesta ya no vale —aunque el valor haya vuelto a `Unknown`—.
    ///
    /// Sólo en memoria y a propósito: la carrera que cierra vive dentro de un
    /// mismo proceso del demonio —un diálogo abierto mientras Configuración
    /// resetea el mismo recurso—; si el demonio se reinicia no hay diálogo en
    /// vuelo que proteger. La decisión persistida sigue siendo la fuente de
    /// verdad; esto es sólo la guarda de concurrencia, así que no engorda el
    /// archivo ni obliga a migrarlo.
    ///
    /// Cada entrada lleva su generación y un **contador de `decide` en vuelo** que
    /// la capturaron (`EstadoGeneracion`). Una entrada no se saca mientras ese
    /// contador sea > 0: un reset que la subió tiene que seguir visible hasta que
    /// **todos** esos `decide` relean la generación, por más que tarden en tomar
    /// el `write_lock` —que no tiene techo de tiempo: otra operación de
    /// Configuración puede retenerlo esperando a `apparmor_parser`—. Por eso la
    /// vida de una entrada se ata a las referencias pendientes y no a un reloj: un
    /// plazo fijo podaría la generación del reset mientras el `decide` todavía
    /// espera el lock, y la respuesta rancia volvería a colarse (#133, hallazgo de
    /// CodeRabbit). Se usa un `std::sync::Mutex` porque las secciones críticas son
    /// brevísimas y así el `Drop` de la guarda puede bajar el contador sin `await`,
    /// lo que cubre también la cancelación y las salidas por error de `decide`.
    generations: Arc<std::sync::Mutex<HashMap<GenKey, EstadoGeneracion>>>,
}

/// Clave de la generación: `(uid, ejecutable, recurso)`.
type GenKey = (u32, String, String);

/// Lo que se guarda por clave: la generación y cuántos `decide` en vuelo la
/// capturaron. La entrada vive mientras `pendientes > 0`.
#[derive(Default)]
struct EstadoGeneracion {
    /// Sube con cada reset del recurso (`RequestAgain`/`ForgetPermission`).
    valor: u64,
    /// `decide` que capturaron esta clave y todavía no terminaron. Mantiene viva
    /// la entrada hasta que relean la generación bajo el `write_lock`.
    pendientes: u32,
}

/// Mantiene viva la entrada de generación de una clave mientras un `decide` está
/// en vuelo. Al soltarse —fin normal, `?`, o cancelación de la tarea— baja el
/// contador de pendientes y saca la entrada si quedó en cero, de modo que el mapa
/// quede acotado a los `decide` concurrentes y no crezca sin techo.
struct GuardaGeneracion {
    generations: Arc<std::sync::Mutex<HashMap<GenKey, EstadoGeneracion>>>,
    key: GenKey,
    /// La generación que `decide` vio al capturar: su línea base.
    base: u64,
}

impl Drop for GuardaGeneracion {
    fn drop(&mut self) {
        let mut gens = self.generations.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(estado) = gens.get_mut(&self.key) {
            estado.pendientes = estado.pendientes.saturating_sub(1);
            if estado.pendientes == 0 {
                gens.remove(&self.key);
            }
        }
    }
}

/// Rejects anything this service cannot honour.
///
/// An unrecognised id is a bug or an attempt to litter the policy with entries
/// the settings screen can never show. A recognised one that nothing enforces
/// is worse: the person would be asked a question, the answer would be stored,
/// and it would change nothing — while looking exactly like a decision that
/// held.
///
/// `key` es la identidad contra la que se iba a guardar, y hace falta porque la
/// respuesta no es la misma para las dos clases que hay. La captura de pantalla
/// no cambia nada anotada contra la ruta de un ejecutable —nadie la consulta
/// por ahí— y sí contra una identidad del portal, que es de donde llega.
fn check_resource(resource_id: &str, key: &str) -> Result<(), FdoError> {
    match Resource::from_id(resource_id) {
        Some(resource) if resource.decision_has_effect_for(key) => Ok(()),
        Some(_) => Err(FdoError::NotSupported(format!(
            "'{resource_id}' todavía no se puede hacer cumplir en VasakOS para \
             '{key}': lo entrega PipeWire o el portal de escritorio, que por ese \
             camino no consultan este servicio, y no hay perfil que lo niegue. \
             No se guarda ninguna decisión al respecto."
        ))),
        None => Err(FdoError::InvalidArgs(format!(
            "recurso desconocido: '{resource_id}'"
        ))),
    }
}

/// Mensaje de error cuando `store.save` falló tras aplicar el perfil. Si además
/// falló restaurarlo, avisa que el perfil pudo quedar aplicado, sin afirmar el
/// estado del kernel.
fn error_tras_save_fallido(save_err: &str, restore_fallo: bool) -> String {
    if restore_fallo {
        format!("{save_err}; además el perfil pudo quedar aplicado: reintentá la decisión")
    } else {
        save_err.to_string()
    }
}

/// Fija el proceso por el que un delegado pregunta, si puede preguntar por él.
///
/// Las dos comprobaciones que separan a un delegado de cualquier otro llamante,
/// juntas y en este orden, para que `CheckPermissionFor` y `QueryPermissionFor`
/// no puedan separarse:
///
/// 1. Que quien pregunta sea uno de los [`DELEGATE_BINARIES`], por la ruta de
///    su ejecutable fijado. Antes de tocar al sujeto: a un programa cualquiera
///    no se le contesta nada sobre otro proceso, ni siquiera si existe.
/// 2. Que el sujeto sea de su usuario, salvo que el delegado corra como root.
///    El servicio de cuentas corre como root y habla por cualquiera; el
///    sincronizador y WirePlumber corren como la persona, y por un proceso de
///    otro usuario se les niega **sin diálogo** — la negativa llega antes de
///    `decide`, que es lo único que pregunta. Ver
///    [`identity::delegate_may_speak_for`].
///
/// Recibe la ruta y el uid del delegado ya resueltos, y no el mensaje, para
/// poder probar la regla sin un bus.
///
/// [`DELEGATE_BINARIES`]: vasak_permissions_protocol::DELEGATE_BINARIES
fn pin_delegated_subject(
    delegate_binary: &str,
    delegate_uid: u32,
    subject_pid: u32,
    subject_start_time: u64,
) -> Result<PinnedCaller, FdoError> {
    if !vasak_permissions_protocol::is_delegate(delegate_binary) {
        return Err(FdoError::AccessDenied(format!(
            "{delegate_binary} no puede consultar permisos en nombre de otro proceso"
        )));
    }

    let subject = PinnedCaller::capture_subject(subject_pid, subject_start_time)
        .map_err(FdoError::InvalidArgs)?;

    if !identity::delegate_may_speak_for(delegate_uid, subject.uid) {
        tracing::warn!(
            "{delegate_binary} (usuario {delegate_uid}) quiso preguntar por el \
             proceso {subject_pid}, que es del usuario {}. Se niega sin preguntar",
            subject.uid
        );
        return Err(FdoError::AccessDenied(
            "el proceso indicado pertenece a otro usuario".into(),
        ));
    }

    Ok(subject)
}

/// Pins the caller of the current message and resolves who it is.
async fn caller_of(connection: &Connection, header: &Header<'_>) -> Result<PinnedCaller, FdoError> {
    let sender = header
        .sender()
        .ok_or_else(|| FdoError::Failed("el mensaje no tiene remitente".into()))?;

    let proxy = DBusProxy::new(connection)
        .await
        .map_err(|e| FdoError::Failed(format!("no se pudo consultar al bus: {e}")))?;

    let name = BusName::from(sender.clone());
    let pid = proxy
        .get_connection_unix_process_id(name.clone())
        .await
        .map_err(|e| FdoError::Failed(format!("no se pudo obtener el PID de {sender}: {e}")))?;
    let uid = proxy
        .get_connection_unix_user(name)
        .await
        .map_err(|e| FdoError::Failed(format!("no se pudo obtener el usuario de {sender}: {e}")))?;

    // Pin immediately: between the bus telling us the PID and us reading its
    // executable, the process could exit and its number be handed to another.
    PinnedCaller::capture(pid, uid).map_err(FdoError::Failed)
}

impl PermissionService {
    /// Emite `PermissionChanged` si el cambio quedó persistido, y sólo entonces.
    ///
    /// Lleva el uid y el recurso, nunca la decisión (ver `permission_changed`). El
    /// suscriptor re-consulta `CheckPermission`. Si el emisor no se puede armar o
    /// la emisión falla, se registra y se sigue: el cambio ya quedó guardado, así
    /// que un error de aviso no se convierte en un fallo del método. Por eso no
    /// devuelve nada. Separado de `set_permission` para poder probarlo sin polkit.
    async fn avisar_cambio(
        connection: &Connection,
        uid: u32,
        resource_id: &str,
        resultado: &zbus::fdo::Result<()>,
    ) {
        if resultado.is_err() {
            return;
        }
        match SignalEmitter::new(connection, SERVICE_PATH) {
            Ok(emisor) => {
                if let Err(e) = Self::permission_changed(&emisor, uid, resource_id).await {
                    // `warn`, no `debug`: esta señal es un mecanismo de revocación
                    // en vivo (#4): si no sale, un consumidor puede seguir creyendo
                    // que tiene un permiso recién revocado, y eso hay que verlo.
                    tracing::warn!(
                        "No se pudo emitir PermissionChanged ({SERVICE_INTERFACE}): {e}"
                    );
                }
            }
            Err(e) => {
                tracing::warn!("No se pudo armar el emisor de PermissionChanged: {e}");
            }
        }
    }
}

impl PermissionService {
    /// Identifica al llamante y exige que sea el agente instalado.
    ///
    /// La comprobación es contra una ruta absoluta y nada más, igual que la del
    /// registro del agente: emparejar por nombre de archivo dejaría que un
    /// programa llamado `vasak-permissions-agent` en la carpeta de la persona
    /// se anotara permisos a nombre de cualquier aplicación.
    async fn solo_el_agente(
        &self,
        connection: &Connection,
        header: &Header<'_>,
    ) -> Result<PinnedCaller, FdoError> {
        let caller = caller_of(connection, header).await?;
        if !crate::agent::is_the_agent(&caller.binary_path()) {
            return Err(FdoError::AccessDenied(format!(
                "sólo el agente de permisos puede tocar las decisiones del \
                 portal; se rechazó {}",
                caller.binary_path()
            )));
        }
        Ok(caller)
    }

    /// Looks up the stored answer, asks the user when there is none, and
    /// remembers what they said.
    /// Deja constancia de un bloqueo que nadie preguntó, y avisa una vez.
    ///
    /// `QueryPermissionFor` contesta sin preguntar, que es lo correcto —el
    /// módulo de WirePlumber ve al cliente al conectarse, y «¿le permitís la
    /// cámara a pactl?» no es una pregunta que alguien pueda contestar—, pero
    /// así como estaba dejaba a la persona sin nada: la aplicación no figuraba
    /// en Privacidad y seguridad, así que no había interruptor que mover, y la
    /// negación no se veía. Bloquear sin poder desbloquear es justo lo que este
    /// servicio existe para no hacer.
    ///
    /// Así que un `unknown` que se va a hacer cumplir se anota y se avisa, igual
    /// que ya se hacía con lo que niega AppArmor. Anotarlo es lo que hace que
    /// después se pueda decidir; avisar es lo que hace que se pueda decidir
    /// ahora.
    ///
    /// Sólo con `unknown`. Un `denied` es una decisión de la persona, y repetir
    /// el aviso de algo que ya contestó es insistir.
    async fn anotar_y_avisar(
        &self,
        connection: &Connection,
        subject: &PinnedCaller,
        resource_id: &str,
    ) {
        let application = subject.describe();

        let primera_vez = self.notices.lock().await.should_notify(
            subject.uid,
            &application.binary_path,
            resource_id,
            std::time::Instant::now(),
        );
        if !primera_vez {
            return;
        }

        crate::audit::registrar_el_intento(
            &self.store,
            &self.write_lock,
            subject.uid,
            &application,
            resource_id,
        )
        .await;

        tracing::info!(
            "Sin decisión para '{resource_id}' de {}; se anota y se avisa al usuario {}",
            application.binary_path,
            subject.uid
        );

        // Aparte: quien pregunta esto está esperando para dejar pasar o no a un
        // cliente que se está conectando, y un agente lento no puede demorar
        // eso.
        //
        // Con el mismo cupo que los avisos de AppArmor, y no con uno propio: lo
        // que se protege es a la persona y al bus, que no distinguen de cuál de
        // los dos caminos vino el aviso. El silencio de arriba no alcanza acá —
        // una andanada de aplicaciones **distintas** son claves distintas, y sin
        // techo cada una abriría su tarea.
        let permiso = match crate::audit::cupo().clone().try_acquire_owned() {
            Ok(permiso) => permiso,
            Err(_) => {
                tracing::debug!("Demasiados avisos a la vez; se descarta el de {resource_id}");
                return;
            }
        };

        let connection = connection.clone();
        let agents = self.agents.clone();
        let uid = subject.uid;
        let resource_id = resource_id.to_string();
        tokio::spawn(async move {
            let _permiso = permiso;
            crate::agent::avisar_de_bloqueo_por_id(
                &connection,
                &agents,
                uid,
                &application,
                &resource_id,
            )
            .await;
        });
    }

    /// El cuerpo de `QueryPermission`, sin D-Bus: lectura pura de lo ya decidido
    /// para `(uid, ejecutable, recurso)`. No abre diálogo, no anota ni audita, y
    /// no toca `generations` ni `write_lock`. Aparte del método para poder
    /// probar esa ausencia de efectos sin un bus.
    fn read_own_decision(
        &self,
        uid: u32,
        binary_path: &str,
        resource_id: &str,
    ) -> zbus::fdo::Result<String> {
        check_resource(resource_id, binary_path)?;

        // Fuera del alcance declarado no hay nada que leer: es «no», igual que
        // en `decide` y `query_permission_for`, y por el mismo motivo.
        if !vasak_permissions_protocol::may_request(binary_path, resource_id) {
            return Ok(Decision::Denied.as_id().to_string());
        }

        let stored = self
            .store
            .load(uid)
            .map_err(FdoError::Failed)?
            .decision(binary_path, resource_id);

        Ok(stored.as_id().to_string())
    }

    /// Lo que se usa al bloquear el mapa de generaciones: recupera un lock
    /// envenenado en vez de propagar el pánico, porque las secciones críticas son
    /// brevísimas y no deberían poder envenenarlo.
    fn generaciones(&self) -> std::sync::MutexGuard<'_, HashMap<GenKey, EstadoGeneracion>> {
        self.generations.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Captura la generación de `(uid, ejecutable, recurso)` al abrir un diálogo y
    /// marca una referencia pendiente. Devuelve una [`GuardaGeneracion`] que, al
    /// soltarse, baja esa referencia y saca la entrada si fue la última. Mientras
    /// la guarda viva, un reset que suba la generación no puede desaparecer antes
    /// de que `decide` la relea —aunque la relectura tarde porque el `write_lock`
    /// no tiene techo de tiempo—.
    fn capturar_generacion(
        &self,
        uid: u32,
        binary_path: &str,
        resource_id: &str,
    ) -> GuardaGeneracion {
        let key = (uid, binary_path.to_string(), resource_id.to_string());
        let base = {
            let mut gens = self.generaciones();
            let estado = gens.entry(key.clone()).or_default();
            estado.pendientes += 1;
            estado.valor
        };
        GuardaGeneracion {
            generations: Arc::clone(&self.generations),
            key,
            base,
        }
    }

    /// La generación actual de `(uid, ejecutable, recurso)`. Mientras haya una
    /// [`GuardaGeneracion`] viva para la clave la entrada existe; si no, es cero.
    fn generacion_actual(&self, uid: u32, binary_path: &str, resource_id: &str) -> u64 {
        self.generaciones()
            .get(&(uid, binary_path.to_string(), resource_id.to_string()))
            .map(|estado| estado.valor)
            .unwrap_or(0)
    }

    /// Marca que la decisión de `(uid, ejecutable, recurso)` cambió de
    /// generación. Un diálogo abierto en una generación anterior deja de poder
    /// registrar su respuesta: un reset que corrió mientras el diálogo estaba
    /// abierto fuerza un consentimiento nuevo, aunque el valor haya vuelto a
    /// `Unknown`. Lo llama cada camino de reset de un recurso puntual
    /// (`RequestAgain`).
    ///
    /// Sólo sube una entrada que **ya existe**: si no hay ningún `decide` en vuelo
    /// que capturó esta clave, no hay diálogo que invalidar y no se crea nada —así
    /// un reset sin diálogo abierto no deja basura en el mapa—.
    fn bump_generacion(&self, uid: u32, binary_path: &str, resource_id: &str) {
        if let Some(estado) =
            self.generaciones()
                .get_mut(&(uid, binary_path.to_string(), resource_id.to_string()))
        {
            estado.valor = estado.valor.wrapping_add(1);
        }
    }

    /// Como [`Self::bump_generacion`] pero para **todos** los recursos de un
    /// `(uid, ejecutable)` con un `decide` en vuelo. `ForgetPermission` olvida el
    /// programa entero, así que invalida cualquier diálogo abierto de cualquiera de
    /// sus recursos; igual que [`Self::bump_generacion`], no crea entradas.
    fn bump_generaciones_de(&self, uid: u32, binary_path: &str) {
        for ((u, b, _), estado) in self.generaciones().iter_mut() {
            if *u == uid && b == binary_path {
                estado.valor = estado.valor.wrapping_add(1);
            }
        }
    }

    async fn decide(
        &self,
        connection: &Connection,
        subject: &PinnedCaller,
        resource_id: &str,
        detail: String,
    ) -> zbus::fdo::Result<bool> {
        let application = subject.describe();

        // Antes que nada, incluso antes de mirar lo que ya se decidió: si el
        // programa está pidiendo algo fuera de su alcance declarado, no hay
        // pregunta que hacer.
        //
        // Que el gestor de archivos pida el correo no es una decisión de la
        // persona — es un fallo o un ataque—, y mostrarle un diálogo la pondría
        // a autorizar exactamente lo que la lista existe para impedir. Se niega
        // sin preguntar y sin guardar nada.
        if !vasak_permissions_protocol::may_request(&application.binary_path, resource_id) {
            tracing::warn!(
                "FUERA DE ALCANCE — {} pidió '{resource_id}', que no está entre \
                 los recursos que puede usar. Se deniega sin preguntar",
                application.binary_path,
            );
            return Ok(false);
        }

        let stored = self
            .store
            .load(subject.uid)
            .map_err(FdoError::Failed)?
            .decision(&application.binary_path, resource_id);

        let decision = match stored {
            Decision::Allowed | Decision::Denied => stored,
            Decision::Unknown => {
                // Refuse without asking once the person has been shown enough
                // dialogs at once. Nothing is recorded: a burst of noise must
                // not permanently deny a program whose dialog was never seen.
                let within_ceiling = self
                    .throttle
                    .lock()
                    .await
                    .allow(subject.uid, std::time::Instant::now());

                if !within_ceiling {
                    tracing::warn!(
                        "Demasiadas consultas de permiso seguidas; se deniega \
                         '{resource_id}' a {} sin preguntar",
                        application.binary_path
                    );
                    return Ok(false);
                }

                // La generación de la decisión al abrir el diálogo (#133).
                // `agent::ask` corre sin el `write_lock` y puede tardar lo que la
                // persona tarde en contestar; si Configuración resetea este recurso
                // en el medio, la generación cambia y la respuesta que vuelve queda
                // rancia. Se captura ANTES de preguntar y se vuelve a comparar bajo
                // el `write_lock`, más abajo. La guarda marca una referencia
                // pendiente que mantiene viva la entrada hasta que esta llamada
                // termine —por cualquier camino, incluida la cancelación—, de modo
                // que la generación del reset no pueda desaparecer antes de la
                // relectura por más que el lock tarde en concederse.
                let guarda_generacion =
                    self.capturar_generacion(subject.uid, &application.binary_path, resource_id);

                let request = PermissionRequest {
                    // Este camino es el de los recursos con nombre, que no
                    // vienen de un perfil: la decisión se guarda por programa.
                    profile: String::new(),
                    application: application.clone(),
                    resource_id: resource_id.to_string(),
                    detail,
                };

                let Some(answer) =
                    agent::ask(connection, &self.agents, subject.uid, &request).await
                else {
                    // The question could not be put to anyone — no agent yet,
                    // or it never answered. Refuse, but remember nothing:
                    // recording this would deny anything that asked during
                    // login for good, and the user would never see a dialog.
                    // Give the slot back too, since no dialog was displayed.
                    self.throttle.lock().await.refund(subject.uid);
                    return Ok(false);
                };

                // A real answer is remembered, refusals included. Storing
                // nothing would re-open the same dialog on the program's very
                // next attempt, and the person could never settle it.
                let _guard = self.write_lock.lock().await;
                let mut policy = self.store.load(subject.uid).map_err(FdoError::Failed)?;
                // Bajo el mismo lock que graba, revalidar que el recurso siga sin
                // decidir. `agent::ask` corrió sin el lock, y Configuración (u otro
                // diálogo) pudo haber guardado una decisión para el mismo
                // UID+ejecutable+recurso mientras el diálogo estaba abierto. Si así
                // fue, la respuesta del diálogo quedó superseded: se honra lo
                // guardado y no se pisa.
                let actual = policy.decision(&application.binary_path, resource_id);
                // Sólo una decisión AUTORITATIVA guardada mientras el diálogo estaba
                // abierto supersede esta respuesta. Un bloqueo OBSERVADO por el audit no
                // es consentimiento: no puede vetar el «Permitir» recién dado.
                if actual != Decision::Unknown
                    && !policy.is_observed_block(&application.binary_path, resource_id)
                {
                    // El programa preguntó: queda registrado que consulta, sin pisar
                    // la decisión guardada.
                    policy.record(&application, resource_id, actual, true);
                    self.store
                        .save(subject.uid, &policy)
                        .map_err(FdoError::Failed)?;
                    return Ok(actual.is_allowed());
                }

                // Bajo el mismo lock, la guarda de generación (#133). El bloque de
                // arriba cubre el caso en que mientras el diálogo estaba abierto se
                // GUARDÓ una decisión concreta; éste cubre el que falta: un reset de
                // Configuración (`RequestAgain`/`ForgetPermission`) que borró la
                // decisión y la dejó de vuelta en `Unknown`. Ahí `actual` vuelve a
                // ser `Unknown` y el bloque anterior no dispara, pero la generación
                // cambió: la respuesta del diálogo es de antes del reset y ya no
                // vale. No se registra nada —no se pisa con una respuesta rancia— y
                // se niega este intento; el próximo chequeo queda `Unknown` y vuelve
                // a preguntar, que es el consentimiento nuevo que el reset pedía.
                let generacion_ahora =
                    self.generacion_actual(subject.uid, &application.binary_path, resource_id);
                if generacion_ahora != guarda_generacion.base {
                    tracing::info!(
                        "Un reset de '{resource_id}' para {} corrió con el diálogo \
                         abierto; se descarta la respuesta vieja y se vuelve a \
                         preguntar en el próximo chequeo",
                        application.binary_path
                    );
                    return Ok(false);
                }

                // `true`: llegó acá porque el programa preguntó, así que va a
                // respetar lo que se conteste aunque ningún perfil lo limite.
                let cambió = policy.record(
                    &application,
                    resource_id,
                    Decision::from_answer(answer),
                    true,
                );
                self.store
                    .save(subject.uid, &policy)
                    .map_err(FdoError::Failed)?;

                // La respuesta persistida suele llevar el recurso de `Unknown` a
                // `Allowed`/`Denied` —un cambio—, y entonces se avisa en vivo igual
                // que `set_permission` (ver `avisar_cambio`). Pero esta rama también
                // se alcanza con un bloqueo OBSERVADO previo (la guarda de arriba no
                // lo deja superseder) y una respuesta que no mueve el veredicto
                // efectivo —Denied observado y la persona elige Deny—: ahí `record`
                // devuelve `false` y no se avisa, igual que los demás caminos, para
                // no emitir sobre un cambio que no ocurrió.
                if cambió {
                    Self::avisar_cambio(connection, subject.uid, resource_id, &Ok(())).await;
                }

                Decision::from_answer(answer)
            }
        };

        if !decision.is_allowed() {
            tracing::info!(
                "Denegado '{resource_id}' a {} (PID {})",
                application.binary_path,
                subject.pid
            );
        }

        Ok(decision.is_allowed())
    }

    /// El núcleo de `RequestAgain`, con la identidad del llamante ya resuelta y
    /// el instante inyectado, para poder probar el alcance, el techo y el olvido
    /// sin un bus — el mismo patrón que `pin_delegated_subject`.
    ///
    /// Sólo olvida la decisión del **propio** llamante sobre **ese** recurso.
    /// Nunca concede: lo más que puede provocar es que el próximo chequeo quede
    /// `Unknown` y vuelva a preguntar.
    async fn reask(
        &self,
        connection: &Connection,
        uid: u32,
        binary_path: &str,
        resource_id: &str,
        now: std::time::Instant,
    ) -> zbus::fdo::Result<()> {
        // Un recurso desconocido, o uno que no se puede hacer cumplir contra este
        // llamante, no tiene diálogo que reabrir: se rechaza igual que en
        // `check_permission`, y antes de tocar nada.
        check_resource(resource_id, binary_path)?;

        // Sólo dentro del alcance declarado del programa. Que el gestor de
        // archivos «se vuelva a pedir» el correo es el mismo fallo o ataque que
        // pedirlo de cero, y la respuesta es la misma: no. Se valida antes del
        // techo, para que un pedido fuera de alcance dé siempre `AccessDenied` y
        // no gaste cupo.
        if !vasak_permissions_protocol::may_request(binary_path, resource_id) {
            tracing::warn!(
                "FUERA DE ALCANCE — {binary_path} quiso volver a pedir \
                 '{resource_id}', que no está entre sus recursos. Se niega"
            );
            return Err(FdoError::AccessDenied(format!(
                "{binary_path} no puede pedir '{resource_id}', así que tampoco \
                 puede volver a pedirlo"
            )));
        }

        // El techo contra la fatiga de permisos. Un re-pedido cada
        // `REASK_COOLDOWN` por (persona, programa, recurso); el segundo seguido
        // no olvida nada y no reabre ningún diálogo.
        if !self
            .reask
            .lock()
            .await
            .allow(uid, binary_path, resource_id, now)
        {
            tracing::info!(
                "Re-pedido de '{resource_id}' por {binary_path} (usuario {uid}) \
                 demasiado seguido; no se reabre el diálogo"
            );
            return Err(FdoError::LimitsExceeded(format!(
                "ya se volvió a pedir '{resource_id}' hace poco; esperá un momento"
            )));
        }

        // Olvidar sólo este recurso de este programa. `forget` (entero) borraría
        // las demás decisiones; acá se saca una sola, para que el próximo chequeo
        // quede `Unknown` y vuelva a preguntar sin perder lo demás.
        // Si olvidar este recurso vuelve a tocar el cortafuegos de red se decide y
        // se fija dentro del `write_lock`, pero el barrido de pids vivos y el aviso
        // corren después de soltarlo.
        let previa;
        let olvidó;
        let estaba_cortado;
        {
            let _guard = self.write_lock.lock().await;
            // Un re-pedido es un reset (#133): sube la generación bajo el mismo lock
            // que `decide` usa para grabar, para que cualquier diálogo abierto de este
            // recurso descarte su respuesta. Se sube siempre, incluso si no había
            // decisión que olvidar: el diálogo pudo haber dejado el recurso en
            // `Unknown` sin que forget_resource tenga nada que sacar, y su respuesta
            // igual tiene que caer.
            self.bump_generacion(uid, binary_path, resource_id);
            let mut policy = self.store.load(uid).map_err(FdoError::Failed)?;
            // La decisión efectiva previa, ANTES de olvidar. Sólo si era una decisión
            // REAL (presente y ≠ `Unknown`) el olvido mueve el veredicto y hay algo que
            // avisar; es el mismo predicado que usa `decided_resources` en el camino de
            // olvidar-el-programa-entero.
            previa = policy.decision(binary_path, resource_id);
            // ¿Había una denegación de red guardada para ESTE recurso? La red no vive
            // en el perfil de AppArmor sino en el cortafuegos eBPF, y `forget_resource`
            // sólo mueve la decisión a `Unknown`: si no se retira el corte, re-pedir la
            // red deja la decisión en `Unknown` pero la red del programa sigue cortada
            // (#145), igual que el gap que #143 cerró en `olvidar_programa`. Sólo
            // `network` deja un corte, y sólo `Denied` lo deja puesto —M0 es
            // default-allow—, así que los demás recursos y `Allowed`/`Unknown` no
            // tienen nada que retirar. Se mira antes del `forget_resource`.
            estaba_cortado = resource_id == "network" && previa == Decision::Denied;
            olvidó = policy.forget_resource(binary_path, resource_id);
            if olvidó {
                self.store.save(uid, &policy).map_err(FdoError::Failed)?;
                // Si el olvido quedó persistido y había un corte de red, se retira acá
                // —`Unknown` no corta— DENTRO de la misma sección crítica que el save,
                // igual que `guardar_red`/`olvidar_programa`, para que el conjunto no
                // diverja de la decisión persistida bajo concurrencia (#142). El
                // barrido de los pids vivos se hace fuera del lock. Si el save falló se
                // propaga el error y el corte queda intacto: no se retira el de un
                // olvido que no llegó a persistirse.
                if estaba_cortado {
                    firewall::enrolar::fijar(&self.red, uid, binary_path, false);
                }
                tracing::info!(
                    "Re-pedido de '{resource_id}' por {binary_path} (usuario {uid}); \
                     se olvidó la decisión anterior, el próximo chequeo vuelve a preguntar"
                );
            } else {
                // No había nada que olvidar: ya estaba en `Unknown`, así que el
                // próximo chequeo iba a preguntar igual. Se deja constancia y no se
                // reescribe el archivo.
                tracing::info!(
                    "Re-pedido de '{resource_id}' por {binary_path} (usuario {uid}); \
                     no había decisión que olvidar"
                );
            }
        }

        if olvidó {
            // Fuera del `write_lock`: descorta los pids vivos del programa contra el
            // conjunto ya fijado, sólo si había un corte de red que retirar (#145).
            if estaba_cortado {
                self.resincronizar_red_viva().await;
            }
            // Olvidar una decisión real la devolvió a `Unknown`: es un cambio
            // persistido, así que se avisa en vivo (#4) con el uid del llamante,
            // igual que `set_permission` (ver `avisar_cambio`). Se emite SÓLO si la
            // decisión previa era real: olvidar un `Unknown` explícito deja el
            // veredicto en `Unknown` y el emit sería redundante. Hoy ese caso no es
            // alcanzable —todo lo que se graba pasa por `from_answer` (Allowed/Denied)
            // o `record_observed_block` (Denied)—, pero el gate queda defensivo y
            // coherente con el camino entero.
            //
            // `network` se emite como los demás: antes se suprimía porque este camino
            // no reconciliaba el corte del cortafuegos y el aviso era engañoso (el
            // suscriptor veía `Unknown` con la red todavía cortada); cerrado ese gap
            // (#145), el aviso vuelve a ser fiel y `vasak-connect` re-consulta sobre un
            // estado ya consistente.
            if previa != Decision::Unknown {
                Self::avisar_cambio(connection, uid, resource_id, &Ok(())).await;
            }
        }
        Ok(())
    }

    /// Guarda la decisión de red de un ejecutable y la lleva al cortafuegos.
    /// Separado de `set_permission` para poder probar la lógica sin un bus (el
    /// resto de `set_permission` necesita identificar al llamante y pasar por
    /// polkit). `allowed` es la posición del switch: `true` deja pasar,
    /// `false` corta —`cortado = !allowed`—.
    async fn guardar_red(
        &self,
        uid: u32,
        binary_path: String,
        allowed: bool,
    ) -> zbus::fdo::Result<bool> {
        // Devuelve si la decisión de red cambió, para que `set_permission` avise
        // en vivo sólo cuando hay algo que refrescar. La resincronización del
        // cortafuegos corre igual, cambie o no la decisión: el mapa de pids vivos
        // se reconcilia siempre, como la reconciliación de AppArmor en la otra vía.
        let cambió = {
            let _guard = self.write_lock.lock().await;
            let mut policy = self.store.load(uid).map_err(FdoError::Failed)?;
            // Descrito por la ruta que se administra, no por el llamante: la
            // pantalla edita la entrada de otro programa.
            let application = identity::describe_path(&binary_path);
            let cambió = policy.record(
                &application,
                "network",
                Decision::from_answer(allowed),
                false,
            );
            self.store.save(uid, &policy).map_err(FdoError::Failed)?;
            // El conjunto de red cortada se actualiza DENTRO de la misma sección
            // crítica que el `save`, no después: así la decisión persistida y el
            // conjunto que lee el camino caliente de `exec` quedan serializados por
            // el `write_lock` y no pueden terminar en órdenes opuestos con dos
            // workers en paralelo (una denegación guardada con la red abierta, #142).
            // El barrido de pids vivos —que sólo lee el conjunto ya fijado— se hace
            // fuera del lock, en `resincronizar_red_viva`.
            firewall::enrolar::fijar(&self.red, uid, &binary_path, !allowed);
            cambió
        };
        self.resincronizar_red_viva().await;
        Ok(cambió)
    }

    /// Lleva un cambio de decisión al perfil de AppArmor y lo persiste.
    /// Separado de `set_permission` para poder probar la lógica sin un bus (el
    /// resto de `set_permission` necesita identificar al llamante y pasar por
    /// polkit). `ahora` es el conjunto de recursos que el perfil representa
    /// después de registrar la decisión, y `resource_id` el recurso que cambió.
    async fn reconciliar_excepcion(
        &self,
        uid: u32,
        binary_path: &str,
        resource_id: &str,
        policy: &policy::UserPolicy,
        ahora: &[Resource],
    ) -> zbus::fdo::Result<()> {
        // Un recurso de consentimiento —second-screen, files, web…— no vive en el
        // perfil de AppArmor: cambiar su decisión no mueve el conjunto que el
        // perfil representa, así que no hay nada que reconciliar y sólo se guarda.
        // Reaplicar igual reescribiría —y recargaría— el perfil machine-wide de la
        // ruta sin que nada de lo que él representa haya cambiado: trabajo de más y
        // una recarga del parser sin motivo.
        //
        // El salteo es POR RECURSO, no por «el conjunto no se movió»: para los
        // recursos que el perfil SÍ representa —cámara, micrófono, credenciales—
        // se reconcilia SIEMPRE, aunque el conjunto coincida. El perfil en disco
        // es machine-wide y pudo quedar desincronizado con la decisión (un
        // `ForgetPermission` que no lo tocó, el grant de otro usuario), y saltear
        // dejaría el perfil concediendo algo que la decisión ya no respalda.
        if !excepcion::afecta_el_perfil(resource_id) {
            return self.store.save(uid, policy).map_err(FdoError::Failed);
        }

        // El perfil es machine-wide y engancha por ruta, sin dimensión por uid:
        // un solo archivo representa a TODOS los usuarios que corren esa ruta.
        // Recomputarlo sólo desde la política de quien llama pisaría los grants de
        // hardware de otro usuario para la misma ruta (#131). Por eso el conjunto
        // que se aplica es la UNIÓN de lo concedido por todos los uid: la
        // contribución de quien llama es `ahora` —su política ya actualizada, que
        // puede no estar guardada aún—, más lo que cada otro uid tiene en disco.
        //
        // Olvidar entra por acá con `ahora` vacío: si algún otro uid todavía
        // concede el recurso, la unión lo conserva y el perfil sigue en pie; si no,
        // la unión queda vacía y `aplicar_en` borra el perfil, como antes (#132).
        //
        // Se calcula ANTES de leer o tocar el perfil: si no se pueden enumerar los
        // uid, la reconciliación aborta acá y el perfil queda intacto, en vez de
        // aplicar una unión incompleta.
        let ahora = self
            .permitidos_union(uid, binary_path, ahora)
            .map_err(FdoError::Failed)?;

        // El texto del perfil en disco antes de tocarlo, para poder volver a él si
        // el guardado falla después de aplicar. Se vuelve al texto EXACTO y no a
        // una lista de recursos recomputada: así un deshacer no depende de volver a
        // calcular la misma unión y no puede perder matices del archivo previo.
        let perfil_previo =
            excepcion::leer_perfil_en(&self.apparmor_dir, binary_path).map_err(|e| {
                FdoError::Failed(format!("no se pudo leer el perfil de {binary_path}: {e}"))
            })?;

        // Primero el perfil, después el archivo de decisiones.
        //
        // El orden no es indiferente y las dos formas de fallar son distintas.
        // Guardando primero, un fallo al aplicar dejaría una decisión escrita
        // que el sistema no cumple: quien la tomó creería que la cámara quedó
        // permitida —o negada— y no sería cierto.
        //
        // Aplicando primero, un fallo deja todo como estaba y el error llega a
        // quien pidió el cambio, que es lo que corresponde. Y si lo que falla
        // es el guardado, se deshace el perfil para que el kernel y el disco no
        // queden diciendo cosas distintas.
        if let Err(error) = excepcion::aplicar_en(
            &self.apparmor_dir,
            &self.apparmor_parser,
            binary_path,
            &ahora,
        ) {
            tracing::warn!("No se pudo aplicar el perfil de {binary_path}: {error}");
            return Err(FdoError::Failed(format!(
                "la decisión no se guardó porque no se pudo aplicar: {error}"
            )));
        }

        if let Err(error) = self.store.save(uid, policy) {
            if let Err(otro) = excepcion::restaurar_perfil_en(
                &self.apparmor_dir,
                &self.apparmor_parser,
                binary_path,
                perfil_previo.as_deref(),
            ) {
                // Deshacer también falló. Se registra fuerte: el perfil quedó
                // en un estado que el archivo de decisiones no describe.
                tracing::error!(
                    "No se pudo guardar la decisión de {binary_path} ni restaurar \
                     el perfil ({otro}); el sistema quedó inconsistente"
                );
                // El perfil pudo quedar aplicado: el llamador tiene que saberlo para
                // reintentar, no sólo que el guardado falló.
                return Err(FdoError::Failed(error_tras_save_fallido(&error, true)));
            }
            return Err(FdoError::Failed(error_tras_save_fallido(&error, false)));
        }
        Ok(())
    }

    /// Los recursos de hardware que el perfil machine-wide de `binary_path` tiene
    /// que conceder: la **unión** de lo concedido por TODOS los uid con política
    /// para esa ruta.
    ///
    /// El perfil de AppArmor engancha por ruta y no distingue uid, así que un solo
    /// archivo representa a todos los usuarios que corren esa ruta. Recomputarlo
    /// desde la política de un solo usuario pisaría los grants de los demás (#131);
    /// la unión los preserva.
    ///
    /// `base` es la contribución de quien llama —su conjunto ya calculado, que
    /// puede no estar guardado aún—, por eso no se relee su `<uid>.json` (todavía
    /// con el valor viejo). Para el resto se lee el archivo de cada uid; uno
    /// ilegible o dañado se saltea, como en el arranque del cortafuegos: un usuario
    /// que falte queda sin su excepción, no con una equivocada.
    ///
    /// Es la unión «el más permisivo gana»: una vez que AppArmor engancha por ruta,
    /// no hay forma de que el kernel aplique un perfil distinto según quién corra el
    /// ejecutable. La decisión real por-uid la sigue tomando la política del daemon
    /// al momento del pedido; esto es sólo el backstop de los AppImage. La
    /// limitación residual está documentada en el `THREAT-MODEL.md` del repo
    /// `Vasak-OS/.github` (sección del perfil de excepción por máquina) y anclada
    /// en el issue #131.
    fn permitidos_union(
        &self,
        caller_uid: u32,
        binary_path: &str,
        base: &[Resource],
    ) -> Result<Vec<Resource>, String> {
        let mut union: Vec<Resource> = base.to_vec();
        // Si no se pueden enumerar los uid, se aborta en vez de seguir con una
        // lista a medias: una enumeración incompleta tomada por completa
        // recomputaría el perfil desde menos uid de los que hay y volvería a pisar
        // los grants de otro —el defecto de #131—. Mejor que la reconciliación
        // falle y el perfil quede como estaba.
        for uid in self.store.uids_con_politica()? {
            if uid == caller_uid {
                continue;
            }
            // Un `<uid>.json` ilegible o dañado SÍ se saltea (no aborta): a
            // diferencia de no poder enumerar, acá se sabe qué uid falta y
            // saltearlo sólo encoge la unión —el perfil queda más restrictivo para
            // esa ruta, nunca concede de más—. Se registra cuál se omitió, que si
            // no el grant de ese usuario desaparece del perfil sin rastro.
            let policy = match self.store.load(uid) {
                Ok(policy) => policy,
                Err(e) => {
                    tracing::warn!(
                        "No se pudo leer la política de uid {uid} al unir el perfil \
                         de {binary_path}; se omite su contribución: {e}"
                    );
                    continue;
                }
            };
            for recurso in excepcion::permitidos_de(&policy, binary_path) {
                if !union.contains(&recurso) {
                    union.push(recurso);
                }
            }
        }
        Ok(union)
    }

    /// Resincroniza los pids vivos contra el conjunto de red cortada **ya fijado**:
    /// barre `/proc` y corta o descorta cada proceso según lo que el conjunto dice
    /// ahora, para que un cambio tenga efecto sin esperar a que la aplicación se
    /// reinicie.
    ///
    /// Se separa a propósito de la actualización del conjunto (`enrolar::fijar`):
    /// esa actualización se hace dentro de la sección crítica que persiste la
    /// decisión —y queda serializada con ella (#142)—, mientras este barrido, que
    /// sólo **lee** el conjunto, corre fuera del `write_lock`.
    ///
    /// Pero leer el conjunto vivo no alcanza para que correr fuera del lock sea
    /// seguro: la foto de `/proc` se saca antes de tomar el candado del enforcer
    /// (para no tenerlo durante todo el escaneo), así que ese candado serializa la
    /// aplicación pero no la foto. Dos barridos podrían sacar la foto en un orden
    /// y aplicarla en el opuesto, y el último en aplicar —con una foto vieja—
    /// dejaría el estado equivocado. Por eso `enrolar::resincronizar` toma el
    /// candado de barrido del contexto (`Contexto::barrido`) alrededor de la foto
    /// **y** de la aplicación: serializa las dos sin tomar el candado del enforcer
    /// durante el escaneo, y así el último barrido en entrar es el que deja el
    /// estado, que siempre refleja el último `fijar`.
    ///
    /// El barrido de `/proc` corre en `spawn_blocking`: lee cientos de entradas y
    /// no debe bloquear el runtime. Si el cortafuegos no se cargó, `resincronizar`
    /// no hace nada (el enforcer compartido está en `None`).
    async fn resincronizar_red_viva(&self) {
        let ctx = self.contexto_cortafuegos();
        if let Err(e) =
            tokio::task::spawn_blocking(move || firewall::enrolar::resincronizar(&ctx)).await
        {
            tracing::error!("No se pudo resincronizar el cortafuegos: {e}");
        }
    }

    /// El contexto del cortafuegos para los barridos: todo lo que `enrolar` y
    /// `dominio` necesitan, con cada pieza clonada del servicio (son `Arc`).
    fn contexto_cortafuegos(&self) -> firewall::enrolar::Contexto {
        firewall::enrolar::Contexto {
            enforcer: Arc::clone(&self.enforcer),
            red: Arc::clone(&self.red),
            barrido: Arc::clone(&self.barrido),
            dominios: Arc::clone(&self.dominios),
            dns: Arc::clone(&self.dns),
        }
    }

    /// Guarda una regla de bloqueo por dominio y la lleva al cortafuegos. Separado
    /// de `set_domain_rule` para poder probar la lógica sin un bus, como
    /// `guardar_red`. Devuelve `Ok` sin tocar nada si la regla ya estaba como se
    /// pide (no reescribe el archivo ni resincroniza de gusto).
    async fn guardar_dominio(
        &self,
        connection: &Connection,
        uid: u32,
        binary_path: String,
        domain: String,
        blocked: bool,
    ) -> zbus::fdo::Result<()> {
        {
            let _guard = self.write_lock.lock().await;
            let mut policy = self.store.load(uid).map_err(FdoError::Failed)?;
            if !policy.set_domain_rule(&binary_path, &domain, blocked) {
                return Ok(()); // ya estaba así: nada que guardar ni resincronizar
            }
            self.store.save(uid, &policy).map_err(FdoError::Failed)?;
        }
        self.sincronizar_dominio(uid, binary_path, domain, blocked)
            .await;
        // La regla quedó persistida y aplicada al cortafuegos: recién ahora se avisa
        // en vivo (#4), igual que `set_permission` y `guardar_red` (que emiten tras
        // sincronizar). Si el aviso saliera antes del `sincronizar_dominio`, el
        // suscriptor (`vasak-connect`) re-consultaría con el cortafuegos todavía sin
        // resincronizar y leería estado viejo. Una regla de bloqueo por dominio es un
        // control de egreso de red, así que se avisa con el recurso `network` —el
        // mismo que emite el interruptor de red (`SetPermission("network")`)—. Es un
        // «refrescá»: el suscriptor re-consulta; la señal no puede cargar el dominio
        // (viaja por el bus del sistema y lo vería cualquiera, como el resto de esta
        // señal).
        Self::avisar_cambio(connection, uid, "network", &Ok(())).await;
        Ok(())
    }

    /// Lleva el cambio de una regla de dominio al cortafuegos: actualiza el modelo
    /// en memoria (para los `exec` y las respuestas de DNS futuras) y barre `/proc`
    /// para enrolar los pids vivos del binario que ahora la tiene o limpiar los que
    /// la perdieron, para que la regla tenga efecto sin reiniciar la app. El barrido
    /// corre en `spawn_blocking`, como el de red.
    async fn sincronizar_dominio(
        &self,
        uid: u32,
        binary_path: String,
        domain: String,
        blocked: bool,
    ) {
        firewall::dominio::fijar(&self.dominios, uid, &binary_path, &domain, blocked);
        let ctx = self.contexto_cortafuegos();
        let ahora = firewall::dominio::ahora_epoch();
        if let Err(e) =
            tokio::task::spawn_blocking(move || firewall::dominio::resincronizar(&ctx, ahora)).await
        {
            tracing::error!("No se pudo resincronizar el bloqueo por dominio: {e}");
        }
    }

    /// Olvida **todas** las decisiones de un programa y sube la generación de
    /// todos sus recursos (#133), bajo el `write_lock`. Separado de
    /// `forget_permission` para poder probar la lógica sin un bus —el resto del
    /// método identifica al llamante y pasa por polkit—, igual que
    /// `reask`/`request_again` y `guardar_red`/`set_permission`. Vive en este
    /// `impl` plano, fuera del bloque `#[interface]`, justamente para que no se
    /// exporte como método D-Bus: expuesto, cualquier proceso de sesión podría
    /// revocar permisos de un `uid`/binario a su elección, sin polkit.
    async fn olvidar_programa(
        &self,
        connection: &Connection,
        uid: u32,
        binary_path: &str,
    ) -> zbus::fdo::Result<()> {
        // Si olvidar vuelve a tocar el cortafuegos de red se decide y se fija dentro
        // del `write_lock`, pero el barrido de pids vivos y los avisos corren después
        // de soltarlo.
        let estaba_cortado;
        let cambiados;
        let resultado;
        {
            let _guard = self.write_lock.lock().await;
            // Olvidar el programa entero también es un reset (#133): sube la
            // generación de todos sus recursos, para que un diálogo abierto de
            // cualquiera de ellos descarte su respuesta en vez de volver a escribirla
            // sobre el `Unknown` que este olvido deja.
            self.bump_generaciones_de(uid, binary_path);
            let mut policy = self.store.load(uid).map_err(FdoError::Failed)?;

            // Qué recursos de hardware (cámara/micrófono/credenciales) tenía
            // concedidos ANTES de olvidar. Son los únicos que viven en el perfil de
            // AppArmor, así que son los que dejaron una excepción en disco. Se mira
            // antes del `forget`, que borra las decisiones.
            //
            // Una identidad del portal no es una ruta de ejecutable: nunca tuvo
            // perfil —`set_permission` la guarda antes de tocar AppArmor por la misma
            // razón—, así que no hay nada que reconciliar y olvidar sólo borra la
            // decisión. Saltearla acá además evita intentar leer un perfil cuyo
            // nombre, derivado de un `app_id` largo, podría exceder `NAME_MAX` y
            // hacer fallar el olvido sin necesidad.
            let tenia_excepcion = if vasak_permissions_protocol::is_portal_key(binary_path) {
                Vec::new()
            } else {
                excepcion::permitidos_de(&policy, binary_path)
            };

            // Los recursos que TENÍAN una decisión tomada antes de olvidar: de cada
            // uno hay que avisar en vivo (#4), porque el olvido los devuelve a
            // `Unknown` y un consumidor que cacheaba la concesión seguiría actuando
            // sobre un permiso que ya no existe. Se captura ANTES del `forget`, que
            // borra el programa entero, igual que `tenia_excepcion`. Incluye TODOS los
            // recursos (no sólo los de hardware del perfil): también red, segunda
            // pantalla, archivos… y, para una identidad del portal, los que haya
            // decidido por esa vía.
            cambiados = policy.decided_resources(binary_path);

            // ¿Había una denegación de red guardada? La red no vive en el perfil de
            // AppArmor sino en el cortafuegos eBPF, y `reconciliar_excepcion` no lo
            // toca: si no se retira el corte, olvidar deja la decisión en `Unknown`
            // pero la red del programa sigue cortada (#143). Sólo `Denied` deja un
            // corte —M0 es default-allow—, así que `Allowed`/`Unknown` no tienen nada
            // que retirar. Se mira antes del `forget`, que borra la decisión.
            estaba_cortado = policy.decision(binary_path, "network") == Decision::Denied;

            policy.forget(binary_path);

            // Olvidar deja la política en `Unknown` para todo el programa, pero el
            // perfil de AppArmor es un archivo aparte: si había una excepción de
            // hardware, el perfil sigue concediendo (`/dev/video*`, el micrófono, las
            // credenciales) a nivel kernel hasta la próxima decisión explícita del
            // mismo ejecutable (#132). Hay que retirarla acá también.
            //
            // Se reconcilia por el MISMO camino que una decisión de Configuración: el
            // conjunto nuevo —`permitidos_de` tras olvidar— es vacío, así que
            // `aplicar` borra el perfil y el general vuelve a enganchar, y
            // `reconciliar_excepcion` deja perfil y decisión consistentes (si no se
            // puede retirar el perfil, no se da el olvido por hecho). El `resource_id`
            // es uno de los recursos que SÍ vivían en el perfil: le dice a
            // `reconciliar_excepcion` que el cambio lo toca; el perfil se reconstruye
            // desde el conjunto completo, no desde ese id.
            //
            // Si no tenía ninguna excepción de hardware, no hay perfil que tocar y
            // alcanza con guardar el olvido.
            resultado = if let Some(recurso) = tenia_excepcion.first() {
                let ahora = excepcion::permitidos_de(&policy, binary_path);
                self.reconciliar_excepcion(uid, binary_path, &recurso.as_id(), &policy, &ahora)
                    .await
            } else {
                self.store.save(uid, &policy).map_err(FdoError::Failed)
            };

            // Si el olvido quedó persistido y había un corte de red, se retira acá
            // —`Unknown` no corta— DENTRO de la misma sección crítica que el save,
            // igual que `guardar_red`, para que el conjunto no diverja de la decisión
            // persistida bajo concurrencia (#142). El barrido de los pids vivos se
            // hace fuera del lock. Si la persistencia falló, el corte queda intacto:
            // no se retira el de un olvido que no llegó a darse por hecho.
            if resultado.is_ok() && estaba_cortado {
                firewall::enrolar::fijar(&self.red, uid, binary_path, false);
            }
        }

        // Fuera del `write_lock`: descorta los pids vivos del programa contra el
        // conjunto ya fijado. Sólo si había un corte que retirar (#143).
        if resultado.is_ok() && estaba_cortado {
            self.resincronizar_red_viva().await;
        }

        // Recién con el olvido ya persistido —y el corte de red ya reconciliado— se
        // avisa, uno por recurso que tenía decisión. `network` se emite como los
        // demás: antes se suprimía porque el olvido no reconciliaba el cortafuegos y
        // el aviso era engañoso (el suscriptor veía `Unknown` con la red todavía
        // cortada); cerrado ese gap (#143), el aviso vuelve a ser fiel y `vasak-connect`
        // re-consulta sobre un estado ya consistente. Si la persistencia falló no se
        // avisa de nada: `avisar_cambio` mira el `Result` y no emite sobre un cambio
        // que no quedó en disco.
        if resultado.is_ok() {
            for recurso in &cambiados {
                Self::avisar_cambio(connection, uid, recurso, &resultado).await;
            }
        }
        resultado
    }
}

#[interface(name = "ar.net.vasak.os.Permissions")]
impl PermissionService {
    /// Whether the calling program may use `resource_id`, asking the user the
    /// first time and remembering the answer.
    ///
    /// `detail` carries context for the dialog — for an online account, which
    /// account is being asked for. It never affects the stored decision, so a
    /// program cannot get a second, differently-worded question by changing it.
    async fn check_permission(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        resource_id: String,
        detail: String,
    ) -> zbus::fdo::Result<bool> {
        // Detrás de identificar al llamante, y no antes: si el recurso se puede
        // hacer cumplir depende de contra qué identidad se guardaría.
        let caller = caller_of(connection, &header).await?;
        check_resource(&resource_id, &caller.binary_path())?;

        self.decide(connection, &caller, &resource_id, detail).await
    }

    /// The same question, asked by a service on behalf of the program that
    /// called *it*.
    ///
    /// Needed because an application does not reach this service directly for an
    /// online account: it asks the account service, which then has to ask here.
    /// Without naming the original program, every application would share one
    /// decision recorded against the account service — which is no decision.
    ///
    /// Only the delegates listed in the protocol may call this, identified the
    /// same way as anyone else: by the executable behind their pinned PID.
    async fn check_permission_for(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        subject_pid: u32,
        subject_start_time: u64,
        resource_id: String,
        detail: String,
    ) -> zbus::fdo::Result<bool> {
        let delegate = caller_of(connection, &header).await?;
        // Un delegado sin privilegios queda confinado a su propio usuario. El
        // de sistema —root, que es como corre el de cuentas porque los tokens
        // viven en archivos de root— habla por cualquiera: es el único que
        // puede, y para eso existe. Ver `pin_delegated_subject`.
        let subject = pin_delegated_subject(
            &delegate.binary_path(),
            delegate.uid,
            subject_pid,
            subject_start_time,
        )?;

        // Contra el sujeto, que es contra quien se guarda: el delegado sólo
        // transporta la pregunta.
        check_resource(&resource_id, &subject.binary_path())?;

        // Un recurso acotado a un único consumidor —hoy `input`— sólo lo puede
        // originar su requester directo, que siempre llega por `CheckPermission`
        // (vasak-connect, decisión #4). La vía delegada permitiría a un delegado
        // admitido disparar el diálogo de consentimiento apuntando al PID real
        // del requester y front-runear la decisión que éste reusa, violando el
        // invariante de consumidor único. Se niega sin diálogo.
        if vasak_permissions_protocol::is_sole_requester_resource(&resource_id) {
            return Err(FdoError::AccessDenied(format!(
                "'{resource_id}' sólo lo pide su consumidor directo, no por delegación"
            )));
        }

        self.decide(connection, &subject, &resource_id, detail)
            .await
    }

    /// Lo que ya se decidió para otro proceso, **sin preguntar nada**.
    ///
    /// `CheckPermissionFor` no sirve para hacer cumplir un permiso desde un
    /// punto que no es una acción de la persona. Ese método pregunta cuando no
    /// sabe, y quien hace cumplir suele enterarse en el peor momento para
    /// preguntar: el módulo de WirePlumber ve a cada cliente **al conectarse**,
    /// y «¿le permitís la cámara a pactl?» no es una pregunta que alguien
    /// pueda contestar. Preguntarla en cada conexión enseñaría a conceder sin
    /// leer, que es exactamente lo que este servicio existe para no hacer.
    ///
    /// Así que acá se lee y no se pregunta: devuelve `allowed`, `denied` o
    /// `unknown`, no abre diálogo y **no guarda nada**. Quien pregunta con
    /// contexto es el portal, que sabe qué aplicación lo pidió y para qué.
    ///
    /// `unknown` no es «permitido»: quien llame tiene que tratarlo como
    /// negado. Se devuelve aparte de `denied` porque son cosas distintas —una
    /// es una decisión de la persona y la otra es que todavía no la tomó— y la
    /// pantalla de Privacidad y seguridad las muestra distinto.
    async fn query_permission_for(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        subject_pid: u32,
        subject_start_time: u64,
        resource_id: String,
    ) -> zbus::fdo::Result<String> {
        let delegate = caller_of(connection, &header).await?;
        let subject = pin_delegated_subject(
            &delegate.binary_path(),
            delegate.uid,
            subject_pid,
            subject_start_time,
        )?;

        check_resource(&resource_id, &subject.binary_path())?;

        // Un recurso acotado a un único consumidor —hoy `input`— sólo lo lee su
        // requester directo por `QueryPermission` (vasak-connect, decisión #4),
        // nunca por delegación, igual que `check_permission_for` lo niega en la
        // vía que pregunta. Si se admitiera acá, un delegado admitido del mismo
        // uid podría consultar el `input` del requester real estando `Unknown`:
        // la rama de abajo llamaría `anotar_y_avisar`, que graba un bloqueo
        // observado (Denied) sobre el sujeto, y ese bloqueo después corta el
        // diálogo de consentimiento real del requester —lo honra `decide`—,
        // dejándolo sin poder decidir. Se niega sin leer ni anotar.
        if vasak_permissions_protocol::is_sole_requester_resource(&resource_id) {
            return Err(FdoError::AccessDenied(format!(
                "'{resource_id}' sólo lo lee su consumidor directo, no por delegación"
            )));
        }

        // Fuera del alcance declarado no hay nada que leer: es «no», igual que
        // en `decide`, y por el mismo motivo — que el gestor de archivos pida
        // el correo es un fallo o un ataque, no una decisión pendiente.
        if !vasak_permissions_protocol::may_request(&subject.binary_path(), &resource_id) {
            return Ok(Decision::Denied.as_id().to_string());
        }

        let stored = self
            .store
            .load(subject.uid)
            .map_err(FdoError::Failed)?
            .decision(&subject.binary_path(), &resource_id);

        if stored == Decision::Unknown {
            self.anotar_y_avisar(connection, &subject, &resource_id)
                .await;
        }

        Ok(stored.as_id().to_string())
    }

    /// Lo que ya se decidió para el **propio** llamante, **sin preguntar y sin
    /// efectos**.
    ///
    /// Es la variante de lectura pura de `CheckPermission`: misma lógica de
    /// lectura, pero sin diálogo, sin auditoría y sin tocar estado. La usa
    /// `vasak-connect` para re-consultar el permiso maestro `input` al rehacer su
    /// chequeo del KVM: abrir un diálogo o dejar rastro en la auditoría por cada
    /// re-chequeo sería ruido, y la decisión real ya se tomó —y se auditó— por
    /// `CheckPermission`. Acá sólo se relee.
    ///
    /// A diferencia de `QueryPermissionFor`, no es para delegados: la identidad
    /// sale de la **conexión** (el ejecutable detrás del pid del llamante), no de
    /// un parámetro, así que una aplicación sólo puede consultar **por sí misma**.
    /// Y a diferencia de aquél, un `unknown` no se anota ni se avisa: esto no hace
    /// cumplir nada, sólo lee, así que no deja constancia de un bloqueo que nadie
    /// provocó —no escribe `observed_block`, no audita, no toca el mapa de
    /// generaciones ni el `write_lock`—.
    ///
    /// Devuelve `allowed`, `denied` o `unknown`. `unknown` no es «permitido»:
    /// quien llame tiene que tratarlo como negado, igual que en
    /// `QueryPermissionFor`.
    async fn query_permission(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        resource_id: String,
    ) -> zbus::fdo::Result<String> {
        // La identidad del LLAMANTE directo, no un sujeto delegado: una lectura
        // pura por sí mismo no necesita —ni debe pasar por— el gate de delegados.
        //
        // Invariante: este método es sólo `caller_of` + delegar, nada en el medio.
        // Toda la lógica —y la garantía de «no deja rastro»— vive en
        // `read_own_decision`, que es lo que cubren las pruebas. Agregar acá un
        // efecto (auditar, `observed_block`, escribir el almacén) rompería esa
        // garantía sin que ninguna prueba de comportamiento lo cace: no se hace.
        let caller = caller_of(connection, &header).await?;
        self.read_own_decision(caller.uid, &caller.binary_path(), &resource_id)
    }

    /// Everything decided for the calling user, as JSON, for the settings
    /// screen. A caller only ever sees its own user's policy.
    async fn list_permissions(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        let caller = caller_of(connection, &header).await?;
        let policy = self.store.load(caller.uid).map_err(FdoError::Failed)?;

        serde_json::to_string(&policy.entries())
            .map_err(|e| FdoError::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Grants or revokes a permission from the settings screen.
    ///
    /// Behind polkit, and that is not a formality: without it any program could
    /// call this and grant itself what it had just been refused, which would
    /// make the entire service decorative.
    async fn set_permission(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        binary_path: String,
        resource_id: String,
        allowed: bool,
    ) -> zbus::fdo::Result<()> {
        check_resource(&resource_id, &binary_path)?;

        // Conceder algo fuera del alcance de un programa se rechaza acá también,
        // y no sólo en `decide`.
        //
        // Si no, la pantalla podría escribir «permitido» sobre un recurso que el
        // programa no puede pedir: `decide` lo negaría igual, así que quedaría un
        // interruptor encendido que no hace nada — la clase de mentira que este
        // servicio existe para no contar. Negarlo sí se acepta: no cambia el
        // resultado, pero tampoco engaña a nadie.
        if allowed && !vasak_permissions_protocol::may_request(&binary_path, &resource_id) {
            return Err(FdoError::AccessDenied(format!(
                "{binary_path} no puede usar '{resource_id}': está fuera de los \
                 recursos que esa aplicación tiene declarados, así que permitirlo \
                 no tendría ningún efecto"
            )));
        }

        let caller = caller_of(connection, &header).await?;
        polkit::authorize(connection, &caller).await?;

        let _guard = self.write_lock.lock().await;
        let mut policy = self.store.load(caller.uid).map_err(FdoError::Failed)?;

        // Describe the target program from the path being managed, not from
        // the caller: the settings screen is editing somebody else's entry.
        let application = identity::describe_path(&binary_path);

        // Una identidad del portal no es un archivo, así que no hay perfil que
        // tocar: se guarda y se termina.
        //
        // No es un atajo. `permitidos_de` diría que la cámara está permitida y
        // `aplicar` intentaría escribir un perfil enganchado a
        // `portal:com.google.Chrome`, que no es una ruta absoluta —lo rechaza
        // `excepcion`, y con razón—, y el error volvería como si no se hubiera
        // podido guardar la decisión. O sea que sin esta rama el interruptor de
        // la pantalla fallaría siempre, que es justo lo que este cambio existe
        // para arreglar.
        // Persiste el cambio por la vía que corresponda al recurso y captura dos
        // cosas: el `resultado` que el método devuelve, y si la decisión efectiva
        // de veras cambió (`cambió`). Cada rama deja la política guardada y
        // reconcilia su lado del sistema (AppArmor o el cortafuegos) SIEMPRE; la
        // señal `PermissionChanged` se emite una sola vez al final, y sólo cuando
        // el cambio quedó en disco **y** movió el veredicto —re-fijar el mismo
        // valor guardado no avisa, igual que los demás caminos del servicio.
        let (cambió, resultado): (bool, zbus::fdo::Result<()>) =
            if vasak_permissions_protocol::is_portal_key(&binary_path) {
                let cambió = policy.record(
                    &application,
                    &resource_id,
                    Decision::from_answer(allowed),
                    true,
                );
                (
                    cambió,
                    self.store
                        .save(caller.uid, &policy)
                        .map_err(FdoError::Failed),
                )
            } else if resource_id == "network" {
                // La red la hace cumplir el cortafuegos eBPF, no un perfil de
                // AppArmor: se guarda la política y se resincroniza el mapa con los
                // pids vivos de ese ejecutable. Se suelta el candado de escritura
                // antes, porque `guardar_red` lo vuelve a tomar. La lógica está
                // aparte para poder probarla sin un bus; devuelve si la decisión
                // cambió.
                drop(_guard);
                match self.guardar_red(caller.uid, binary_path, allowed).await {
                    Ok(cambió) => (cambió, Ok(())),
                    Err(e) => (false, Err(e)),
                }
            } else {
                // `false`: esto es la pantalla fijando una decisión, no el programa
                // preguntando. Si ya era de los que preguntan, `record` lo conserva.
                let cambió = policy.record(
                    &application,
                    &resource_id,
                    Decision::from_answer(allowed),
                    false,
                );
                let ahora = excepcion::permitidos_de(&policy, &binary_path);
                (
                    cambió,
                    self.reconciliar_excepcion(
                        caller.uid,
                        &binary_path,
                        &resource_id,
                        &policy,
                        &ahora,
                    )
                    .await,
                )
            };

        // Avisa en vivo de un cambio exitoso —concesión o revocación—, ya
        // persistido (ver `avisar_cambio`), y sólo si movió el veredicto: re-fijar
        // el mismo valor no refresca nada en el suscriptor. `avisar_cambio` ya no
        // emite si `resultado` es `Err`. Nunca cambia el resultado del método.
        if cambió {
            Self::avisar_cambio(connection, caller.uid, &resource_id, &resultado).await;
        }

        resultado
    }

    /// Forgets a program entirely, so the next time it asks the user is asked
    /// again. Also behind polkit.
    async fn forget_permission(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        binary_path: String,
    ) -> zbus::fdo::Result<()> {
        let caller = caller_of(connection, &header).await?;
        polkit::authorize(connection, &caller).await?;
        self.olvidar_programa(connection, caller.uid, &binary_path)
            .await
    }

    /// Deja que una aplicación vuelva a pedir **su propio** permiso sobre un
    /// recurso: olvida la decisión que tenía para ese recurso, de modo que el
    /// próximo chequeo quede `Unknown` y vuelva a abrir el diálogo. Es el
    /// prerequisito de un botón «pedir permiso de nuevo».
    ///
    /// ── Por qué NO pasa por polkit, a diferencia de `ForgetPermission` ────────
    ///
    /// `ForgetPermission` olvida un programa **cualquiera**, elegido por quien
    /// llama, y por eso está detrás de polkit: sin él una aplicación le borraría
    /// a otra lo que la persona decidió. Esto es lo contrario, y la diferencia es
    /// lo que lo hace seguro sin autenticar:
    ///
    /// - **Sólo por sí misma.** La identidad del llamante sale de la **conexión**
    ///   —el ejecutable detrás de su pid fijado, igual que en `CheckPermission`—
    ///   y no de un parámetro. No hay forma de nombrar otro binario, así que no
    ///   se puede re-pedir por otro. Un parámetro `binary_path` lo permitiría: por
    ///   eso no existe.
    /// - **Sólo un recurso suyo, y dentro de su alcance.** `may_request` lo acota
    ///   igual que a `SetPermission`; fuera de alcance es `AccessDenied`.
    /// - **Nunca concede.** Lo único que hace es olvidar, que a lo sumo provoca
    ///   una pregunta. No hay camino por el que termine en `Allowed`.
    ///
    /// Pedir la contraseña para que una aplicación se vuelva a preguntar a sí
    /// misma enseñaría a tipearla sin leer, como en `RecordPortalDecision`.
    ///
    /// ── Qué la contiene igual ────────────────────────────────────────────────
    ///
    /// Que no haya polkit no quiere decir que no haya límite. Sin uno, esto sería
    /// una forma de reabrir el diálogo una y otra vez hasta que la persona ceda
    /// de cansada —la fatiga de permisos que polkit evita en `ForgetPermission`—.
    /// Así que hay un techo por (persona, programa, recurso): un re-pedido cada
    /// minuto; el segundo seguido devuelve error y no reabre nada. Ver
    /// [`throttle::ReaskThrottle`].
    async fn request_again(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        resource_id: String,
    ) -> zbus::fdo::Result<()> {
        let caller = caller_of(connection, &header).await?;
        self.reask(
            connection,
            caller.uid,
            &caller.binary_path(),
            &resource_id,
            std::time::Instant::now(),
        )
        .await
    }

    /// Lo que se decidió para una aplicación que llegó por el portal.
    ///
    /// La contesta el backend del portal **antes** de abrir ningún diálogo. Sin
    /// esto la respuesta se preguntaba y se descartaba: Chrome llegó a pedir
    /// compartir la pantalla cuatro veces en veinte segundos, y no había nada
    /// que retirar después.
    ///
    /// Devuelve `allowed`, `denied` o `unknown`, que es lo que hay que
    /// distinguir: sólo el tercero abre el diálogo. Un booleano obligaría a
    /// convertir «todavía no se decidió» en un «no», y entonces lo que una vez
    /// se rechazó nunca se volvería a preguntar y lo que nunca se preguntó
    /// quedaría rechazado para siempre.
    ///
    /// **Sólo el agente.** Este método lee la política de quien llama, así que
    /// contestarle a cualquiera diría qué tiene permitido una persona a
    /// cualquier programa que sepa hablar D-Bus.
    async fn portal_decision(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        app_id: String,
        resource_id: String,
    ) -> zbus::fdo::Result<String> {
        let caller = self.solo_el_agente(connection, &header).await?;

        let Some(key) = vasak_permissions_protocol::portal_key(&app_id) else {
            // Sin identidad utilizable no hay nada guardado que buscar. Se
            // contesta «sin decidir», que deja al agente preguntando cada vez
            // —lo de siempre— en vez de inventar una respuesta.
            return Ok(Decision::Unknown.as_id().to_string());
        };
        check_resource(&resource_id, &key)?;

        let decision = self
            .store
            .load(caller.uid)
            .map_err(FdoError::Failed)?
            .decision(&key, &resource_id);

        Ok(decision.as_id().to_string())
    }

    /// Anota lo que la persona contestó en el diálogo del portal.
    ///
    /// ── Por qué esto no pasa por polkit ─────────────────────────────────────
    ///
    /// `SetPermission` sí pasa, y la diferencia no es un descuido. Ahí la
    /// pantalla de configuración cambia una decisión **ya tomada**, y sin
    /// autenticar cualquier programa podría concederse lo que se le acababa de
    /// negar. Acá lo que se anota es la respuesta que la persona acaba de dar
    /// en un diálogo que apareció por algo que ella misma hizo. Pedirle la
    /// contraseña encima del «permitir» que ya apretó es enseñarle a tipearla
    /// sin leer, y eso cuesta más de lo que cuida.
    ///
    /// Lo que sostiene el método es lo otro: sólo lo puede llamar el agente
    /// instalado, que es el único que muestra ese diálogo. Sin esa comprobación
    /// cualquier programa local se anotaría la cámara a nombre de Chrome sin
    /// que apareciera nada en pantalla, que es peor que no guardar nada.
    async fn record_portal_decision(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        app_id: String,
        resource_id: String,
        allowed: bool,
    ) -> zbus::fdo::Result<()> {
        let caller = self.solo_el_agente(connection, &header).await?;

        let key = vasak_permissions_protocol::portal_key(&app_id).ok_or_else(|| {
            FdoError::InvalidArgs(format!(
                "'{app_id}' no sirve como identidad de aplicación, así que no se \
                 guarda ninguna decisión a su nombre"
            ))
        })?;
        check_resource(&resource_id, &key)?;

        let application = identity::describe_path(&key);

        let _guard = self.write_lock.lock().await;
        let mut policy = self.store.load(caller.uid).map_err(FdoError::Failed)?;
        // `true`: el portal pregunta antes de entregar el recurso y respeta la
        // respuesta, que es lo que este campo quiere decir. Sin él la pantalla
        // mostraría el interruptor apagado por no tener perfil que lo sostenga.
        let cambió = policy.record(
            &application,
            &resource_id,
            Decision::from_answer(allowed),
            true,
        );
        self.store
            .save(caller.uid, &policy)
            .map_err(FdoError::Failed)?;

        // La decisión del portal quedó persistida: se avisa en vivo igual que
        // `set_permission` (ver `avisar_cambio`), y sólo si movió el veredicto —
        // re-anotar la misma respuesta no refresca nada en el suscriptor. Lleva el
        // uid del usuario cuya política se tocó —el del agente, que corre por ese
        // usuario—.
        if cambió {
            Self::avisar_cambio(connection, caller.uid, &resource_id, &Ok(())).await;
        }

        tracing::info!(
            "Portal: '{resource_id}' {} para {app_id}",
            if allowed { "permitido" } else { "denegado" }
        );
        Ok(())
    }

    /// Lo que algún perfil bloqueó y todavía nadie decidió.
    ///
    /// Sale como JSON por la misma razón que las consultas de permiso: la forma
    /// vive en un solo lugar y no se repite como firma de D-Bus en cada lado.
    ///
    /// No pide autorización: leer qué se bloqueó no concede nada, y pedir la
    /// contraseña para *mirar* haría que la pantalla de seguridad la pida al
    /// abrirse, que es la forma más rápida de que la gente aprenda a tipearla
    /// sin leer.
    ///
    /// Pero sí se mira **quién** pregunta, y se devuelve sólo lo suyo. Este
    /// servicio atiende a todos los del equipo y la lista lleva rutas de
    /// archivos: devolverla entera contaría qué tiene otra persona en su
    /// carpeta a cualquiera que sepa llamar a un método de D-Bus.
    async fn list_blocked(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        let caller = caller_of(connection, &header).await?;
        let lista = crate::local::listar(&self.pendientes, caller.uid);
        serde_json::to_string(&lista)
            .map_err(|e| FdoError::Failed(format!("no se pudo serializar: {e}")))
    }

    /// El mapa de conexiones en vivo del cortafuegos, como JSON, para la pantalla
    /// (M1 del #93). Read-only y observacional: lista qué destinos vio cada
    /// ejecutable, con el veredicto, el conteo y la última vez.
    ///
    /// Filtrado por el uid del llamante, igual que `list_blocked` y por el mismo
    /// motivo: este servicio atiende a todo el equipo y los destinos son datos de
    /// la persona. Un cliente sin privilegios sólo ve los suyos; nunca los de
    /// otra. El programa BPF clava el uid real del `connect()`, así que el filtro
    /// no se puede eludir cambiando de uid efectivo.
    ///
    /// No persiste nada: el modelo vive en memoria y se desvanece al reiniciar.
    async fn list_connections(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        let caller = caller_of(connection, &header).await?;
        let foto = self
            .modelo
            .lock()
            .map(|m| m.instantanea(caller.uid))
            .unwrap_or_default();
        serde_json::to_string(&foto)
            .map_err(|e| FdoError::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Avisa de que se observó una conexión **nueva** para un usuario, para que la
    /// pantalla del mapa en vivo se refresque sin sondear.
    ///
    /// Lleva **sólo** el uid, no el destino: la señal viaja por el bus del sistema
    /// y se entrega a cualquiera, así que no puede cargar los destinos de una
    /// persona. Es un «refrescá»; el cliente llama a `ListConnections`, que filtra
    /// por su uid y sólo le da lo suyo.
    #[zbus(signal)]
    async fn connection_observed(emisor: &SignalEmitter<'_>, uid: u32) -> zbus::Result<()>;

    /// Avisa de que un permiso **cambió** para un usuario —concesión o
    /// revocación—, para que un cliente suscrito se refresque en vivo sin sondear.
    /// El daemon de `vasak-connect` la usa para cortar la inyección del teléfono en
    /// cuanto se revoca el recurso maestro `input` (#4).
    ///
    /// Cubre **todo** cambio hecho por los métodos del servicio de permisos, no sólo
    /// el de `SetPermission`: se emite tras guardar con éxito, y **sólo cuando la
    /// decisión efectiva cambió**, en cada vía que muta una decisión —fijar desde
    /// Configuración (`SetPermission`), olvidar un programa entero (`ForgetPermission`,
    /// un aviso por recurso que tenía decisión), volver a pedir un recurso
    /// (`RequestAgain`), la respuesta de un diálogo `Unknown` → permitido/denegado
    /// (`CheckPermission`), la decisión del portal (`RecordPortalDecision`) y una regla
    /// de bloqueo por dominio (`SetDomainRule`)—. El recurso `network` cubre tanto el
    /// interruptor maestro de red (`SetPermission("network")`) como las reglas por
    /// dominio (`SetDomainRule`): ambas se avisan con ese mismo `resource_id`. Si la
    /// persistencia falla, no se emite: no hay cambio que refrescar.
    ///
    /// Un camino que no cambia el veredicto ya guardado **no avisa**, aunque persista
    /// con éxito: re-fijar el mismo valor desde Configuración (`SetPermission`,
    /// incluido el interruptor de red) o re-anotar la misma respuesta del portal
    /// (`RecordPortalDecision`) no emite, lo mismo que un diálogo cuya respuesta quedó
    /// superseded o una regla de dominio que ya estaba como se pedía. Lo decide el
    /// `bool` que [`policy::UserPolicy::record`] y las reglas idempotentes devuelven.
    /// La reconciliación del lado del sistema —el perfil de AppArmor, el mapa de pids
    /// del cortafuegos— sí corre en cada persistencia exitosa, cambie o no el
    /// veredicto; lo único que se gatea es esta señal.
    ///
    /// **No** cubre los bloqueos **observados** por el audit: cuando un analizador ve
    /// que el kernel cortó un acceso, persiste `Unknown` → `Denied`
    /// (`record_observed_block`) sin emitir esta señal. Esa transición sólo
    /// restringe —un consumidor que todavía tenía `Unknown` ya deniega o pregunta—,
    /// así que no abre nada que haga falta refrescar en vivo; no es fail-open.
    ///
    /// Lleva **sólo** el uid y el `resource_id` que cambió; nunca `binary_path` ni
    /// la decisión. La señal viaja por el bus del sistema y se entrega a cualquiera,
    /// así que no puede cargar datos sensibles ni el veredicto. Es un «refrescá»: el
    /// suscriptor vuelve a consultar `CheckPermission`, el método filtrado y
    /// autoritativo. Mismo patrón de privacidad que `ConnectionObserved`, que sólo
    /// lleva el uid.
    #[zbus(signal)]
    async fn permission_changed(
        emisor: &SignalEmitter<'_>,
        uid: u32,
        resource_id: &str,
    ) -> zbus::Result<()>;

    /// Prende o apaga una regla de **bloqueo por dominio** por aplicación (M2 del
    /// #93): a `binary_path` se le corta (o se le restaura) el egreso al `domain`.
    ///
    /// Detrás de polkit, como todo lo que cambia la política —y por el mismo motivo
    /// que `SetPermission`: sin él una aplicación podría escribirse o borrarse sus
    /// propias reglas—. La identidad del llamante (su uid) sale de la conexión, no
    /// de un argumento, así que la regla se guarda contra **su** política y nadie
    /// puede tocar la de otro usuario.
    ///
    /// El `domain` se normaliza y se valida ([`vasak_permissions_protocol::valid_domain`]):
    /// una entrada que no es un nombre de host se rechaza antes de tocar nada. La
    /// regla es sobre la **ruta de un ejecutable** (hay pids que enrolar), no sobre
    /// una identidad del portal.
    ///
    /// El daemon es quien resuelve el dominio a IPs y puebla el mapa BPF, desde el
    /// snoop de DNS; este método **nunca** recibe una IP, sólo el dominio. Nada del
    /// tráfico se persiste: sólo la regla.
    async fn set_domain_rule(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        binary_path: String,
        domain: String,
        blocked: bool,
    ) -> zbus::fdo::Result<()> {
        // Una regla de dominio es sobre un ejecutable con pid, no sobre una
        // identidad del portal (que no tiene proceso que enrolar).
        if vasak_permissions_protocol::is_portal_key(&binary_path) || !binary_path.starts_with('/')
        {
            return Err(FdoError::InvalidArgs(format!(
                "una regla de bloqueo por dominio necesita la ruta de un ejecutable, \
                 no «{binary_path}»"
            )));
        }
        let Some(domain) = vasak_permissions_protocol::valid_domain(&domain) else {
            return Err(FdoError::InvalidArgs(format!(
                "«{domain}» no es un dominio válido"
            )));
        };

        let caller = caller_of(connection, &header).await?;
        polkit::authorize(connection, &caller).await?;

        self.guardar_dominio(connection, caller.uid, binary_path, domain, blocked)
            .await
    }

    /// Las reglas de bloqueo por dominio del **usuario que llama**, como JSON (una
    /// fila `(binary_path, domain)` por regla). Filtradas por su uid por
    /// construcción: se carga su propia política, igual que `ListConnections` sólo
    /// le da sus conexiones. Un cliente nunca ve las reglas de otra persona.
    async fn list_domain_rules(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        let caller = caller_of(connection, &header).await?;
        let policy = self.store.load(caller.uid).map_err(FdoError::Failed)?;
        serde_json::to_string(&policy.domain_rules())
            .map_err(|e| FdoError::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Prende o apaga el **log persistente de bloqueos** del cortafuegos (M3 del
    /// #93).
    ///
    /// Detrás de polkit: es un ajuste **global y sensible** —el log dice quién se
    /// conectó a dónde, de todos los usuarios del equipo—, así que cambiarlo tiene
    /// que ser tan difícil como cualquier otro cambio de política, no algo que una
    /// aplicación se conceda sola.
    ///
    /// **F4:** el flag lo escribe el daemon (en los ajustes globales y en el
    /// interruptor en memoria); el *contenido* del log sale del ring, nunca de un
    /// argumento D-Bus. Acá sólo llega el booleano.
    ///
    /// **Apagar ≠ borrar:** apagar detiene las escrituras y deja lo guardado;
    /// borrar es `ClearFirewallLog`, aparte.
    async fn set_firewall_logging(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        enabled: bool,
    ) -> zbus::fdo::Result<()> {
        let caller = caller_of(connection, &header).await?;
        polkit::authorize(connection, &caller).await?;

        // Se persiste primero y recién después se prende/apaga en memoria: si el
        // guardado falla, el interruptor en vivo no queda diciendo algo que el disco
        // no respalda. El candado de escritura serializa contra los guardados de
        // política sobre el mismo directorio.
        {
            let _guard = self.write_lock.lock().await;
            let mut settings = self.store.load_settings();
            settings.firewall_logging_enabled = enabled;
            self.store
                .save_settings(&settings)
                .map_err(FdoError::Failed)?;
        }
        self.log.set_enabled(enabled);
        tracing::info!(
            "Log de bloqueos del cortafuegos {} por el usuario {}",
            if enabled { "prendido" } else { "apagado" },
            caller.uid
        );
        Ok(())
    }

    /// Si el log de bloqueos está prendido. No cambia nada ni pide autorización:
    /// leer el estado de un interruptor no concede nada.
    async fn firewall_logging_enabled(&self) -> zbus::fdo::Result<bool> {
        Ok(self.log.enabled())
    }

    /// El log de bloqueos del cortafuegos como JSON (una [`FirewallLogEntry`] por
    /// bloqueo), **filtrado por el uid del llamante** —como `ListConnections` y
    /// `ListBlocked`, y por el mismo motivo: este servicio atiende a todo el equipo y
    /// el log dice quién se conectó a dónde—. Un usuario sólo ve sus propios
    /// bloqueos; nunca los de otra persona.
    ///
    /// No pide autorización: leer lo propio no concede nada (pedir la contraseña para
    /// *mirar* enseñaría a tipearla sin leer). El uid del llamante sale de la
    /// conexión, no de un argumento.
    ///
    /// [`FirewallLogEntry`]: vasak_permissions_protocol::FirewallLogEntry
    async fn read_firewall_log(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        let caller = caller_of(connection, &header).await?;
        let entradas = self.log.leer(caller.uid);
        serde_json::to_string(&entradas)
            .map_err(|e| FdoError::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Borra el log de bloqueos **entero**, de todos los usuarios.
    ///
    /// Detrás de polkit: borrar es una acción destructiva y explícita, aparte de
    /// apagar (apagar deja el log; esto lo borra). Como el archivo es de todo el
    /// equipo, y borrarlo requiere la autenticación de polkit, no se expone un borrado
    /// por uid —no haría más seguro un archivo que ya pide la contraseña para
    /// vaciarse—.
    async fn clear_firewall_log(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<()> {
        let caller = caller_of(connection, &header).await?;
        polkit::authorize(connection, &caller).await?;

        self.log.borrar().map_err(FdoError::Failed)?;
        tracing::info!(
            "Log de bloqueos del cortafuegos borrado por el usuario {}",
            caller.uid
        );
        Ok(())
    }

    /// Permite exactamente lo que se bloqueó: ese perfil, esa ruta, esos
    /// permisos.
    ///
    /// Detrás de polkit, como todo lo que cambia la política. Escribe la
    /// excepción en `/etc/apparmor.d/local/<perfil>` y recarga el perfil, así
    /// que tiene efecto sin reiniciar nada.
    ///
    /// La ruta y los permisos **no** se toman del llamador: se buscan en la
    /// lista de bloqueos por perfil y ruta. Aceptar una máscara arbitraria
    /// dejaría que un programa pidiera `rwlkm` sobre algo que sólo se le negó
    /// leer, y la persona estaría autorizando más de lo que la pantalla dice.
    async fn allow_blocked(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        profile: String,
        path: String,
    ) -> zbus::fdo::Result<()> {
        let caller = caller_of(connection, &header).await?;
        polkit::authorize(connection, &caller).await?;

        // Sólo de la propia lista: si no, alguien podría permitirle a un
        // programa de otra persona el acceso a un archivo de ella.
        let bloqueo = crate::local::listar(&self.pendientes, caller.uid)
            .into_iter()
            .find(|b| b.perfil == profile && b.ruta == path)
            .ok_or_else(|| FdoError::InvalidArgs("ese bloqueo ya no está en la lista".into()))?;

        let regla = crate::local::regla_para(&bloqueo.ruta, &bloqueo.mascara)
            .map_err(|m| FdoError::InvalidArgs(m.to_string()))?;

        let _guard = self.write_lock.lock().await;
        // El archivo y el kernel se mueven juntos o no se mueve ninguno.
        crate::local::conceder_y_recargar(&bloqueo.perfil, &regla, &crate::local::raiz())
            .map_err(FdoError::Failed)?;

        // Recién ahora sale de la lista: sacarlo antes de que la política esté
        // en efecto dejaría a la persona sin el aviso y sin el permiso.
        crate::local::quitar(&self.pendientes, caller.uid, &profile, &path);
        Ok(())
    }

    /// Saca un bloqueo de la lista sin permitirlo: la respuesta es que no.
    ///
    /// No hace falta autorizar: no conceder nada es el estado en el que ya
    /// estaba, así que esto no cambia lo que el sistema permite.
    async fn dismiss_blocked(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        profile: String,
        path: String,
    ) -> zbus::fdo::Result<()> {
        // Sin autorizar, pero sólo sobre lo propio: descartar el bloqueo de otra
        // persona le sacaría de la vista algo que ella todavía tiene que
        // decidir, y no volvería a aparecer hasta el próximo intento.
        let caller = caller_of(connection, &header).await?;
        crate::local::quitar(&self.pendientes, caller.uid, &profile, &path);
        Ok(())
    }

    /// Vuelve a bloquear algo que se había permitido.
    async fn revoke_blocked(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        profile: String,
        rule: String,
    ) -> zbus::fdo::Result<()> {
        let caller = caller_of(connection, &header).await?;
        polkit::authorize(connection, &caller).await?;

        let _guard = self.write_lock.lock().await;
        crate::local::revocar_y_recargar(&profile, &rule, &crate::local::raiz())
            .map_err(FdoError::Failed)
    }

    /// Lo que ya se le permitió a un perfil, para poder retirarlo.
    async fn list_allowed(&self, profile: String) -> zbus::fdo::Result<String> {
        if !crate::local::perfil_valido(&profile) {
            return Err(FdoError::InvalidArgs("nombre de perfil inválido".into()));
        }
        let reglas = crate::local::concedidas_en(&profile, &crate::local::raiz());
        serde_json::to_string(&reglas)
            .map_err(|e| FdoError::Failed(format!("no se pudo serializar: {e}")))
    }

    /// Offers this connection as the dialog agent for the calling user.
    ///
    /// Accepted only from the installed agent binary — see `AgentRegistry`.
    async fn register_agent(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        object_path: String,
    ) -> zbus::fdo::Result<()> {
        let caller = caller_of(connection, &header).await?;
        let sender = header
            .sender()
            .ok_or_else(|| FdoError::Failed("el mensaje no tiene remitente".into()))?
            .to_string();

        self.agents
            .lock()
            .await
            .register(caller.uid, &caller.binary_path(), sender, object_path)
            .map_err(FdoError::AccessDenied)?;

        tracing::info!(
            "Agente de permisos registrado para el usuario {}",
            caller.uid
        );
        Ok(())
    }
}

/// Drops agents whose connection has gone, so a later request fails fast
/// instead of waiting out the answer timeout against a name nobody owns.
async fn watch_for_departed_agents(connection: Connection, agents: SharedAgents) {
    use futures_util::StreamExt;

    let proxy = match DBusProxy::new(&connection).await {
        Ok(proxy) => proxy,
        Err(error) => {
            tracing::error!("No se pudo vigilar el bus: {error}");
            return;
        }
    };

    let mut changes = match proxy.receive_name_owner_changed().await {
        Ok(stream) => stream,
        Err(error) => {
            tracing::error!("No se pudo escuchar NameOwnerChanged: {error}");
            return;
        }
    };

    while let Some(signal) = changes.next().await {
        let Ok(args) = signal.args() else { continue };
        // An empty new owner means the name went away.
        if args.new_owner().is_none() {
            agents.lock().await.forget_connection(args.name());
        }
    }
}

/// The system bus, always, in a released build.
///
/// Debug builds can be pointed at a session bus to exercise the service
/// without root. The escape hatch is compiled out of release entirely rather
/// than guarded at runtime: a permission service that could be moved onto a
/// bus the user controls would be no service at all.
#[cfg(debug_assertions)]
fn service_bus() -> zbus::Result<zbus::connection::Builder<'static>> {
    if std::env::var_os("VASAK_PERMISSIONS_TEST_ROOT").is_some() {
        tracing::warn!("MODO DE DESARROLLO: usando el bus de sesión");
        return zbus::connection::Builder::session();
    }
    zbus::connection::Builder::system()
}

#[cfg(not(debug_assertions))]
fn service_bus() -> zbus::Result<zbus::connection::Builder<'static>> {
    zbus::connection::Builder::system()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let agents: SharedAgents = Arc::new(Mutex::new(AgentRegistry::default()));

    // El vigilante del registro del kernel también anota decisiones, así que
    // comparte el almacén y —sobre todo— el mismo candado de escritura: son dos
    // escritores sobre el mismo archivo.
    let store = PolicyStore::from_environment();
    let write_lock = Arc::new(Mutex::new(()));
    let store_para_el_vigilante = store.clone();
    let write_lock_para_el_vigilante = Arc::clone(&write_lock);

    let pendientes = local::pendientes_nuevos();

    // El cortafuegos por aplicación. Se carga **antes** de leer la política para
    // tenerlo listo cuando se reconcilie, pero el conjunto de red cortada se arma
    // de la política ya guardada. Falla cerrado y ruidoso: si no carga, se avisa
    // fuerte y se sigue sin él —el resto del servicio (cámara, cuentas) no
    // depende del cortafuegos—, pero nunca se cree que está activo cuando no lo
    // está.
    // El modelo del mapa en vivo (M1): sólo en memoria, se desvanece al reiniciar.
    // Se comparte entre el lector del ring buffer y `ListConnections`.
    let modelo = firewall::conexiones::modelo_nuevo();

    // Al cargar el cortafuegos se le saca el ring buffer `EVENTS` (el mapa en
    // vivo) **antes** de envolverlo en el `Enforcer`: sale del `Ebpf` una sola vez
    // y se lo lleva el lector; el mapa `BLOCKED` del enforcement queda en el
    // `Ebpf`. Si no carga, no hay ring que leer y el mapa en vivo queda vacío.
    let (enforcer_inicial, ring_eventos) = match firewall::Firewall::load() {
        Ok(mut fw) => {
            let ring = fw.tomar_eventos();
            (Some(firewall::Enforcer::nuevo(fw)), ring)
        }
        Err(e) => {
            tracing::error!(
                "No se pudo cargar el cortafuegos por aplicación: {e}. \
                 El kill-switch de red NO está activo; el resto del servicio sí"
            );
            (None, None)
        }
    };
    let enforcer: firewall::enrolar::EnforcerCompartido =
        Arc::new(std::sync::Mutex::new(enforcer_inicial));
    let red: firewall::enrolar::RedCortada =
        Arc::new(std::sync::Mutex::new(store.red_cortada_inicial()));
    // El candado que serializa los barridos de pids vivos, compartido por el
    // servicio (barridos en vivo) y el contexto del conector (barrido inicial):
    // los dos pueden correr a la vez una vez que el bus atiende, así que ordenar
    // foto+aplicación entre ellos necesita el mismo candado (#142).
    let barrido: firewall::enrolar::BarridoCompartido = Arc::new(std::sync::Mutex::new(()));
    // La política de bloqueo por dominio (M2), proyectada de la política guardada,
    // y el snoop de DNS que la hace cumplir: el modelo `(uid, IP) → dominio` que el
    // hilo del snoop puebla y del que salen las IPs a cortar. Se crean acá —no
    // dentro del lector del ring— porque el conector de procesos y `SetDomainRule`
    // los necesitan aunque el mapa en vivo no se lance.
    let dominios: firewall::dominio::DominiosBloqueados =
        firewall::dominio::dominios_bloqueados_nuevo(store.domain_rules_initial());
    let dns = firewall::dns::modelo_dns_nuevo();
    // El log de bloqueos (M3), al lado de las políticas (mismo directorio, de root
    // y 0700). Arranca con el interruptor que dicen los ajustes globales: **apagado**
    // en un sistema recién instalado. Existe aunque el cortafuegos no cargue (el
    // lector no corre, pero `SetFirewallLogging`/`ReadFirewallLog`/`ClearFirewallLog`
    // sí): el flag persiste y el log se puede leer o borrar igual.
    let log = firewall::registro::nuevo(
        store.directory(),
        store.load_settings().firewall_logging_enabled,
    );

    let service = PermissionService {
        store,
        apparmor_dir: std::path::PathBuf::from(excepcion::DIRECTORIO),
        apparmor_parser: std::path::PathBuf::from("apparmor_parser"),
        agents: Arc::clone(&agents),
        write_lock,
        throttle: Arc::new(Mutex::new(PromptThrottle::default())),
        notices: Arc::new(Mutex::new(NoticeThrottle::default())),
        reask: Arc::new(Mutex::new(ReaskThrottle::default())),
        pendientes: Arc::clone(&pendientes),
        enforcer: Arc::clone(&enforcer),
        red: Arc::clone(&red),
        barrido: Arc::clone(&barrido),
        modelo: Arc::clone(&modelo),
        dominios: Arc::clone(&dominios),
        dns: Arc::clone(&dns),
        log: Arc::clone(&log),
        generations: Arc::new(std::sync::Mutex::new(HashMap::new())),
    };

    let connection = service_bus()?
        .name(SERVICE_NAME)?
        .serve_at(SERVICE_PATH, service)?
        .build()
        .await?;

    tokio::spawn(watch_for_departed_agents(
        connection.clone(),
        agents.clone(),
    ));
    // Avisa de lo que los perfiles de AppArmor bloquean. Sin esto, el bloqueo
    // es correcto pero invisible: se ve una cámara que no anda y nadie sabe por
    // qué.
    // La caché de pid → ruta, que llena un hilo escuchando los arranques de
    // proceso del kernel. Es lo que permite nombrar a un programa que se cerró
    // apenas se le negó el acceso, que es el caso más común.
    let procesos = procesos::cache_nueva();
    let procesos_para_el_hilo = Arc::clone(&procesos);
    // El contexto del cortafuegos para el conector: enrola por exec/fork y limpia
    // por exit. Si el cortafuegos no se cargó, el enforcer está en `None` y no
    // hace nada.
    let contexto = firewall::enrolar::Contexto {
        enforcer: Arc::clone(&enforcer),
        red: Arc::clone(&red),
        barrido: Arc::clone(&barrido),
        dominios: Arc::clone(&dominios),
        dns: Arc::clone(&dns),
    };
    // Barrido inicial de `/proc`: corta los pids vivos que la política ya marca
    // (M0) y enrola los de binarios con regla de dominio (M2, con el conjunto de
    // IPs vacío hasta que el snoop resuelva), antes de empezar a confiar en el
    // conector. En `spawn_blocking` para no bloquear el runtime con `/proc`.
    let contexto_inicial = contexto.clone();
    let _ = tokio::task::spawn_blocking(move || {
        // El forzado del resolvedor del sistema (M2, PR-C) se prepara ANTES de
        // enrolar los pids de dominio: así `FORCE_RESOLVER` queda con el bit
        // `FORCE_DNS` correcto desde el primer enrolado. `poblar_doh` escribe la
        // lista estática; `refrescar` lee `resolv.conf` y fija `SYSTEM_RESOLVERS`.
        firewall::resolver::poblar_doh(&contexto_inicial);
        firewall::resolver::refrescar(&contexto_inicial);
        firewall::enrolar::resincronizar(&contexto_inicial);
        firewall::dominio::resincronizar(&contexto_inicial, firewall::dominio::ahora_epoch());
    })
    .await;
    // Barrido periódico de TTL del bloqueo por dominio: baja las IPs cuyo snoop
    // venció. Sin esto, una IP que dejó de resolver el dominio seguiría cortada
    // hasta el próximo evento del binario. Cada 30 s; `barrer` sólo toca mutexes.
    let contexto_barrido = contexto.clone();
    tokio::spawn(async move {
        let mut tic = tokio::time::interval(std::time::Duration::from_secs(30));
        tic.tick().await; // la primera es inmediata; se descarta
        loop {
            tic.tick().await;
            let ctx = contexto_barrido.clone();
            let _ = tokio::task::spawn_blocking(move || {
                // Re-leer `resolv.conf` por si cambió el resolvedor del sistema
                // (M2, PR-C), y bajar las IPs de dominio vencidas por TTL (PR-B).
                firewall::resolver::refrescar(&ctx);
                firewall::dominio::barrer(&ctx, firewall::dominio::ahora_epoch());
                // Reintentar las limpiezas M0 que quedaron pendientes (un `unblock`
                // de BPF que falló de verdad, o una clave huérfana por reciclaje de
                // pid): sin esto el reintento espera a un cambio de switch o a un
                // exec posterior del pid (#148 parte 2). Es un camino ACOTADO a las
                // claves huérfanas ya anotadas, NO un resync completo: no barre
                // `/proc` ni re-deriva el conjunto deseado. Todo bajo el candado del
                // enforcer; el caso normal es que no haya nada pendiente y el walk
                // sea trivial. Devuelve si quedan cortes deseados fallidos que el
                // reintento acotado difirió por ambiguos (ver abajo, #158).
                let hay_cortes_fallidos = ctx
                    .enforcer
                    .lock()
                    .ok()
                    .and_then(|mut guard| {
                        guard.as_mut().map(|enf| {
                            if enf.hay_pendientes_m0() {
                                for e in enf.reintentar_pendientes_m0() {
                                    tracing::error!(
                                        "Cortafuegos (reintento de pendientes M0): {e}"
                                    );
                                }
                            }
                            enf.hay_cortes_fallidos()
                        })
                    })
                    .unwrap_or(false);
                // #158: si tras el reintento acotado SIGUEN quedando cortes deseados
                // fallidos, son los que ese camino difiere por ambiguos —varias
                // identidades del mismo pid, o un corte activo bajo otra identidad—:
                // sin `deseados` no puede elegir la encarnación viva, así que los deja
                // para un reconcile dirigido por evento. Sin este tick, el proceso
                // vivo queda sin cortar hasta ese evento aunque el mapa BPF ya se haya
                // recuperado. Un `resincronizar` completo —con `deseados` fresco de
                // `/proc` y la política viva— re-aplica el corte salteado con la
                // identidad correcta, cerrando la ventana sin esperar el evento.
                //
                // Es seguro correrlo periódicamente desde #154: la guarda de
                // conservación juzga al pid por su exe ANOTADO (`marked_identities`),
                // no por el que `/proc` reporta ahora, así que un proceso que borró su
                // ejecutable en vivo (o un líder multihilo zombie) YA no se cae de
                // `deseados` y se descorta —el fail-open que motivó el camino acotado
                // (hallazgo de CodeRabbit en #155) quedó cerrado—. `resincronizar`
                // toma el candado de barrido y el del enforcer por su cuenta, así que
                // se llama con el del enforcer ya soltado. Gateado por
                // `hay_cortes_fallidos` para no barrer `/proc` en el caso normal, en
                // que el reintento acotado resolvió todo y no quedó nada ambiguo.
                if hay_cortes_fallidos {
                    firewall::enrolar::resincronizar(&ctx);
                }
            })
            .await;
        }
    });
    std::thread::spawn(move || procesos::escuchar(procesos_para_el_hilo, Some(contexto)));

    // El lector del mapa en vivo (M1/M2): lee el ring buffer `EVENTS`, enriquece
    // con el ejecutable del pid (la misma caché) y con el dominio del snoop de DNS,
    // y vuelca al modelo. Sólo si el cortafuegos cargó y entregó el ring; si no, el
    // enforcement sigue y el mapa en vivo queda vacío. Degrada ruidoso sin tumbar el
    // servicio.
    if let Some(ring) = ring_eventos {
        // El snoop de DNS: un hilo que lee las respuestas DNS por NFLOG y puebla el
        // modelo `(uid, IP) → dominio`. Lo consumen dos cosas: el lector del ring,
        // que enriquece cada conexión con el dominio (M1), y el **bloqueo por
        // dominio** (M2), al que el snoop le empuja las IPs recién resueltas por el
        // `contexto`. Observacional y sólo en memoria. Degrada ruidoso si no puede
        // instalar la regla (sin `nft`/CAP_NET_ADMIN): el mapa sigue, sin dominios.
        let dns_para_el_hilo = Arc::clone(&dns);
        let contexto_snoop = firewall::enrolar::Contexto {
            enforcer: Arc::clone(&enforcer),
            red: Arc::clone(&red),
            barrido: Arc::clone(&barrido),
            dominios: Arc::clone(&dominios),
            dns: Arc::clone(&dns),
        };
        std::thread::spawn(move || firewall::dns::escuchar(dns_para_el_hilo, Some(contexto_snoop)));
        tokio::spawn(firewall::mapa::escuchar(
            ring,
            connection.clone(),
            Arc::clone(&modelo),
            Arc::clone(&procesos),
            Arc::clone(&dns),
            Arc::clone(&red),
            Arc::clone(&dominios),
            Arc::clone(&log),
        ));
    }

    tokio::spawn(audit::vigilar(
        connection.clone(),
        agents,
        store_para_el_vigilante,
        write_lock_para_el_vigilante,
        procesos,
        pendientes.clone(),
    ));

    tracing::info!("{SERVICE_NAME} escuchando en {SERVICE_PATH} ({SERVICE_INTERFACE})");
    std::future::pending::<()>().await;
    Ok(())
}

#[cfg(test)]
mod delegation_tests {
    use super::*;

    /// El uid con el que corre la prueba, leído de donde lo lee el demonio para
    /// el sujeto: el dueño de `/proc/<pid>`.
    fn own_uid() -> u32 {
        std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").expect("/proc/self"))
    }

    /// El proceso de la prueba como sujeto: existe, está vivo y su momento de
    /// arranque es el de verdad.
    fn own_process() -> (u32, u64) {
        let pid = std::process::id();
        let start_time = crate::polkit::start_time_of(pid).expect("momento de arranque");
        (pid, start_time)
    }

    /// Un uid que no es el de la prueba ni root, sea quien sea quien la corre.
    fn someone_else(uid: u32) -> u32 {
        if uid == 1 {
            2
        } else {
            uid.wrapping_add(1).max(1)
        }
    }

    fn is_access_denied(result: &Result<PinnedCaller, FdoError>) -> bool {
        matches!(result, Err(FdoError::AccessDenied(_)))
    }

    /// El caso para el que el sincronizador entró en la lista: una aplicación
    /// de la misma persona le pide lo guardado y él pregunta en su nombre.
    #[test]
    fn el_sincronizador_pregunta_por_un_proceso_de_su_propio_usuario() {
        let (pid, start_time) = own_process();
        let subject =
            pin_delegated_subject("/usr/bin/vasak-accounts-sync", own_uid(), pid, start_time)
                .expect("un proceso de su propio usuario tiene que poder nombrarlo");
        assert_eq!(subject.pid, pid);
        assert_eq!(subject.uid, own_uid());
    }

    /// Y por uno de otro usuario, no: se niega antes de `decide`, que es lo
    /// único que abre un diálogo. Si esto pasara, una copia del sincronizador
    /// corrida por cualquiera leería las decisiones de otra persona en el valor
    /// de retorno y le abriría diálogos en su sesión.
    #[test]
    fn el_sincronizador_no_pregunta_por_un_proceso_de_otro_usuario() {
        let (pid, start_time) = own_process();
        let delegate_uid = someone_else(own_uid());

        let result = pin_delegated_subject(
            "/usr/bin/vasak-accounts-sync",
            delegate_uid,
            pid,
            start_time,
        );
        // El mensaje no lleva los uid: CodeQL marca cualquier camino de un uid a
        // una salida, aunque sea el texto de una prueba.
        assert!(
            is_access_denied(&result),
            "un delegado pudo preguntar por un proceso de otro usuario"
        );
    }

    /// La misma regla alcanza a WirePlumber, que también corre como la persona.
    /// No es una regla nueva para el sincronizador: es la de todo delegado sin
    /// privilegios.
    #[test]
    fn wireplumber_tampoco_pregunta_por_otro_usuario() {
        let (pid, start_time) = own_process();

        assert!(pin_delegated_subject("/usr/bin/wireplumber", own_uid(), pid, start_time).is_ok());
        assert!(is_access_denied(&pin_delegated_subject(
            "/usr/bin/wireplumber",
            someone_else(own_uid()),
            pid,
            start_time,
        )));
    }

    /// El servicio de cuentas corre como root y sigue hablando por cualquiera:
    /// sumar al sincronizador no le cambia nada.
    #[test]
    fn el_servicio_de_cuentas_como_root_sigue_hablando_por_cualquiera() {
        let (pid, start_time) = own_process();
        assert!(pin_delegated_subject("/usr/bin/vasak-accounts", 0, pid, start_time).is_ok());
    }

    /// Quien no es delegado no llega ni a fijar al sujeto: la respuesta es
    /// `AccessDenied` aunque el pid no exista, y no un error que diga si
    /// existe o no.
    #[test]
    fn un_programa_que_no_es_delegado_no_llega_al_sujeto() {
        for binary in [
            "/usr/bin/vasak-mail",
            "/home/alguien/.local/bin/vasak-accounts-sync",
            "/tmp/vasak-accounts-sync",
        ] {
            let result = pin_delegated_subject(binary, 0, 999_999_999, 0);
            assert!(is_access_denied(&result), "{binary}");
        }
    }

    /// Los tres del almacén se aceptan contra la ruta de un ejecutable, que es
    /// contra lo que el sincronizador va a preguntar.
    #[test]
    fn el_servicio_acepta_los_recursos_del_almacen() {
        for id in ["store.email", "store.calendar", "store.contacts"] {
            assert!(
                check_resource(id, "/usr/bin/vasak-contacts").is_ok(),
                "{id} no se acepta"
            );
        }
    }

    /// `input` (KVM del teléfono) se acepta contra el ejecutable de
    /// `vasak-connect`, que es quien lo consulta. Sin `decision_has_effect` el
    /// servicio lo rechazaría con NotSupported y la decisión no se guardaría.
    #[test]
    fn el_servicio_acepta_el_recurso_input_para_vasak_connect() {
        let result = check_resource("input", "/usr/bin/vasak-connect");
        assert!(result.is_ok(), "{result:?}");
    }

    /// El historial de correo de la libreta se acepta contra su ejecutable, no
    /// se puede hacer cumplir como frontera (la base está al alcance de la misma
    /// persona) y por el portal no llega: no hay nada que guardar ahí.
    #[test]
    fn el_servicio_acepta_el_historial_de_correo_de_la_libreta() {
        let id = "store.email.interactions";
        assert!(
            check_resource(id, "/usr/bin/vasak-contacts").is_ok(),
            "{id} no se acepta"
        );
        let key =
            vasak_permissions_protocol::portal_key("com.google.Chrome").expect("identidad válida");
        assert!(matches!(
            check_resource(id, &key),
            Err(FdoError::NotSupported(_))
        ));
        // Un id parecido es un recurso desconocido, no el recorte de `store.email`.
        assert!(matches!(
            check_resource("store.email.interactions.extra", "/usr/bin/vasak-contacts"),
            Err(FdoError::InvalidArgs(_))
        ));
    }

    /// La web se acepta contra el ejecutable de Lince (consentimiento, no
    /// frontera) y no contra el portal; un id parecido es desconocido.
    #[test]
    fn el_servicio_acepta_la_web_de_lince() {
        assert!(check_resource("web", "/usr/bin/vasak-assistant").is_ok());
        let key =
            vasak_permissions_protocol::portal_key("com.google.Chrome").expect("identidad válida");
        assert!(matches!(
            check_resource("web", &key),
            Err(FdoError::NotSupported(_))
        ));
        assert!(matches!(
            check_resource("web.search", "/usr/bin/vasak-assistant"),
            Err(FdoError::InvalidArgs(_))
        ));
    }

    /// La segunda pantalla se acepta contra el ejecutable de `vasak-connect`
    /// (consentimiento, no frontera) y no contra el portal. Sin esto el servicio
    /// la rechazaba con `NotSupported` y la persona no podía decidirla.
    #[test]
    fn el_servicio_acepta_la_segunda_pantalla_de_connect() {
        assert!(check_resource("second-screen", "/usr/bin/vasak-connect").is_ok());
        let key =
            vasak_permissions_protocol::portal_key("com.google.Chrome").expect("identidad válida");
        assert!(matches!(
            check_resource("second-screen", &key),
            Err(FdoError::NotSupported(_))
        ));
        assert!(matches!(
            check_resource("second-screen.extra", "/usr/bin/vasak-connect"),
            Err(FdoError::InvalidArgs(_))
        ));
    }

    /// Un área inventada es un recurso desconocido, y contra una identidad del
    /// portal no hay nada que guardar: por ahí no llega ninguna lectura.
    #[test]
    fn el_servicio_rechaza_lo_que_no_es_del_almacen() {
        assert!(matches!(
            check_resource("store.algo", "/usr/bin/vasak-contacts"),
            Err(FdoError::InvalidArgs(_))
        ));
        let key =
            vasak_permissions_protocol::portal_key("com.google.Chrome").expect("identidad válida");
        assert!(matches!(
            check_resource("store.contacts", &key),
            Err(FdoError::NotSupported(_))
        ));
    }
}

#[cfg(test)]
mod tests_interfaz {
    use super::*;

    use zbus::object_server::Interface;

    fn un_servicio() -> PermissionService {
        PermissionService {
            store: PolicyStore::new(),
            // Una ruta que no existe y nunca se escribe: estos tests no ejercen
            // la reconciliación con un perfil real, igual que `log`.
            apparmor_dir: std::path::PathBuf::from("/nonexistent/apparmor.d"),
            apparmor_parser: std::path::PathBuf::from("apparmor_parser"),
            agents: Arc::new(Mutex::new(AgentRegistry::default())),
            write_lock: Arc::new(Mutex::new(())),
            throttle: Arc::new(Mutex::new(PromptThrottle::default())),
            notices: Arc::new(Mutex::new(NoticeThrottle::default())),
            reask: Arc::new(Mutex::new(ReaskThrottle::default())),
            pendientes: Default::default(),
            enforcer: Arc::new(std::sync::Mutex::new(None)),
            red: Arc::new(std::sync::Mutex::new(Default::default())),
            barrido: Arc::new(std::sync::Mutex::new(())),
            modelo: firewall::conexiones::modelo_nuevo(),
            dominios: firewall::dominio::dominios_bloqueados_nuevo(Default::default()),
            dns: firewall::dns::modelo_dns_nuevo(),
            log: firewall::registro::nuevo(std::path::Path::new("/nonexistent"), false),
            generations: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    fn introspeccion() -> String {
        let servicio = un_servicio();
        let mut xml = String::new();
        servicio.introspect_to_writer(&mut xml, 0);
        xml
    }

    /// El mapa en vivo se llama como la pantalla cree, no recibe nada y contesta
    /// un JSON (`s`); y la señal lleva **sólo el uid** (`u`): la señal va al bus
    /// del sistema, y si llevara el destino lo vería cualquiera.
    #[test]
    fn el_mapa_en_vivo_expone_list_connections_y_una_senal_que_solo_lleva_el_uid() {
        let xml = introspeccion();
        let metodo = bloque_del_metodo(&xml, "ListConnections");
        assert!(entradas(&metodo).is_empty(), "{metodo}");
        assert_eq!(salidas(&metodo), vec!["s"], "{metodo}");

        let inicio = xml
            .find(r#"<signal name="ConnectionObserved">"#)
            .unwrap_or_else(|| panic!("falta la señal ConnectionObserved en:\n{xml}"));
        let senal = &xml[inicio..inicio + xml[inicio..].find("</signal>").unwrap()];
        assert_eq!(
            senal.matches("<arg").count(),
            1,
            "la señal lleva un solo argumento: {senal}"
        );
        assert!(senal.contains(r#"type="u""#), "{senal}");
    }

    /// `olvidar_programa` es la lógica interna que `ForgetPermission` llama
    /// *después* de pasar por polkit. Si vive dentro del bloque `#[interface]`,
    /// zbus la exporta como `OlvidarPrograma(uid, binary_path)` **sin polkit**:
    /// cualquiera en el bus revoca permisos de otro usuario. La interfaz no debe
    /// exponerla, y el camino autorizado (`ForgetPermission`) debe seguir ahí.
    #[test]
    fn la_interfaz_no_expone_olvidar_programa_y_conserva_forget_permission() {
        let xml = introspeccion();

        assert!(
            !xml.contains(r#"<method name="OlvidarPrograma">"#),
            "OlvidarPrograma se exporta por D-Bus sin polkit:\n{xml}"
        );
        assert!(
            xml.contains(r#"<method name="ForgetPermission">"#),
            "falta ForgetPermission, el único camino autorizado:\n{xml}"
        );
    }

    /// La señal de cambio de permiso aparece en el XML y lleva el uid (`u`) y el
    /// recurso (`s`), nada más: nunca el `binary_path` ni la decisión. Igual que
    /// `ConnectionObserved`, viaja por el bus del sistema y se entrega a
    /// cualquiera, así que cargar el veredicto (un `b`) filtraría lo decidido para
    /// una persona. El suscriptor re-consulta `CheckPermission`, que sí filtra.
    #[test]
    fn la_senal_de_cambio_de_permiso_lleva_uid_y_recurso_sin_la_decision() {
        let xml = introspeccion();
        let inicio = xml
            .find(r#"<signal name="PermissionChanged">"#)
            .unwrap_or_else(|| panic!("falta la señal PermissionChanged en:\n{xml}"));
        let senal = &xml[inicio..inicio + xml[inicio..].find("</signal>").unwrap()];
        assert_eq!(
            senal.matches("<arg").count(),
            2,
            "la señal lleva uid y recurso, y nada más: {senal}"
        );
        assert!(senal.contains(r#"type="u""#), "{senal}");
        assert!(senal.contains(r#"type="s""#), "{senal}");
        assert!(
            !senal.contains(r#"type="b""#),
            "la señal no puede cargar la decisión: {senal}"
        );
    }

    /// Conexión punto a punto entre dos extremos, sin bus: devuelve (servicio, oyente).
    pub(super) async fn par_de_conexiones() -> (Connection, Connection) {
        let (lado_servicio, lado_oyente) = tokio::net::UnixStream::pair().unwrap();
        let guid = zbus::Guid::generate();
        let (servicio, oyente) = tokio::try_join!(
            zbus::connection::Builder::unix_stream(lado_servicio)
                .server(guid)
                .unwrap()
                .p2p()
                .build(),
            zbus::connection::Builder::unix_stream(lado_oyente)
                .p2p()
                .build(),
        )
        .unwrap();
        (servicio, oyente)
    }

    /// Cuenta las señales `PermissionChanged` que llegan al oyente y devuelve sus
    /// cuerpos `(uid, recurso)`. Se corta con un mensaje `Fin` posterior: los mensajes
    /// de una conexión llegan en orden, así que cuando el `Fin` llega ya llegó
    /// todo lo emitido antes, sin dormir.
    pub(super) async fn senales_recibidas(
        servicio: &Connection,
        oyente: &Connection,
    ) -> Vec<(u32, String)> {
        senales_en(zbus::MessageStream::from(oyente), servicio).await
    }

    /// Como [`senales_recibidas`], pero con el flujo ya suscripto. Hay que usarla
    /// cuando entre la emisión y la lectura hay trabajo asíncrono: el flujo sólo ve
    /// lo que llega después de suscribirse, así que se suscribe ANTES de actuar.
    pub(super) async fn senales_en(
        mut flujo: zbus::MessageStream,
        servicio: &Connection,
    ) -> Vec<(u32, String)> {
        use futures_util::StreamExt;
        servicio
            .emit_signal(
                None::<&str>,
                SERVICE_PATH,
                "ar.net.vasak.os.Test",
                "Fin",
                &(),
            )
            .await
            .unwrap();
        let mut vistas = Vec::new();
        while let Some(msg) = flujo.next().await {
            let msg = msg.unwrap();
            let h = msg.header();
            match h.member().map(|m| m.as_str()) {
                Some("Fin") => break,
                Some("PermissionChanged") => {
                    vistas.push(msg.body().deserialize::<(u32, String)>().unwrap())
                }
                _ => {}
            }
        }
        vistas
    }

    /// Un cambio persistido emite `PermissionChanged` exactamente una vez, con el
    /// uid y el recurso y nada más: el cuerpo es `(u, s)`, sin decisión ni ruta.
    #[tokio::test]
    async fn un_cambio_persistido_emite_permission_changed_una_vez_con_uid_y_recurso() {
        let (servicio, oyente) = par_de_conexiones().await;
        PermissionService::avisar_cambio(&servicio, 1000, "input", &Ok(())).await;
        let vistas = senales_recibidas(&servicio, &oyente).await;
        assert_eq!(vistas, vec![(1000, "input".to_string())]);
    }

    /// Un cambio que falló antes de persistir (polkit niega, fuera de alcance,
    /// error al guardar) no avisa de nada: no hay cambio que refrescar.
    #[tokio::test]
    async fn un_cambio_que_fallo_no_emite_permission_changed() {
        let (servicio, oyente) = par_de_conexiones().await;
        let fallo: zbus::fdo::Result<()> = Err(FdoError::AccessDenied("no".into()));
        PermissionService::avisar_cambio(&servicio, 1000, "input", &fallo).await;
        assert!(senales_recibidas(&servicio, &oyente).await.is_empty());
    }

    /// Si la emisión falla (el otro extremo se fue), el aviso no hace caer al
    /// método: el cambio ya quedó guardado y `avisar_cambio` no devuelve error.
    #[tokio::test]
    async fn un_fallo_de_emision_no_tumba_el_cambio_ya_persistido() {
        let (servicio, _oyente) = par_de_conexiones().await;
        // Se cierra la conexión EMISORA (no sólo el otro extremo): después de
        // `close` toda escritura falla, así que la emisión falla seguro.
        servicio.clone().close().await.unwrap();
        let emisor = SignalEmitter::new(&servicio, SERVICE_PATH).unwrap();
        assert!(
            PermissionService::permission_changed(&emisor, 1000, "input")
                .await
                .is_err(),
            "con la emisora cerrada la emisión tiene que fallar"
        );
        // Ejerce la rama de fallo: no entra en pánico ni propaga; el retorno es `()`.
        let () = PermissionService::avisar_cambio(&servicio, 1000, "input", &Ok(())).await;
    }

    /// El bloqueo por dominio (M2) expone `SetDomainRule` y `ListDomainRules` con
    /// las firmas que la pantalla arma: setear toma `(binary_path, domain, blocked)`
    /// y no devuelve nada; listar no toma nada y devuelve JSON (`s`). La IP nunca
    /// aparece: el daemon la resuelve del snoop, no la recibe.
    #[test]
    fn el_bloqueo_por_dominio_expone_setear_y_listar_con_su_firma() {
        let xml = introspeccion();

        let setear = bloque_del_metodo(&xml, "SetDomainRule");
        // Dos cadenas (ruta, dominio) y un booleano, en ese orden; nada de salida.
        assert_eq!(entradas(&setear), vec!["s", "s", "b"], "{setear}");
        assert!(salidas(&setear).is_empty(), "{setear}");

        let listar = bloque_del_metodo(&xml, "ListDomainRules");
        assert!(entradas(&listar).is_empty(), "{listar}");
        assert_eq!(salidas(&listar), vec!["s"], "{listar}");
    }

    /// La interfaz exporta los nombres que el agente llama.
    ///
    /// El agente los manda como cadenas; acá los genera zbus a partir del
    /// nombre de la función. Renombrar `portal_decision` compila de las dos
    /// puntas y deja al agente llamando a un método que no existe — y el fallo
    /// no se ve: la consulta falla, se devuelve «sin decidir», aparece el
    /// diálogo. O sea que se vería igual que antes de este cambio, que es la
    /// peor forma posible de romperse.
    #[test]
    fn los_metodos_del_portal_se_llaman_como_el_agente_cree() {
        let xml = introspeccion();

        for metodo in [
            vasak_permissions_protocol::PORTAL_DECISION_METHOD,
            vasak_permissions_protocol::RECORD_PORTAL_DECISION_METHOD,
        ] {
            assert!(
                xml.contains(&format!(r#"<method name="{metodo}">"#)),
                "la interfaz no exporta {metodo}:\n{xml}"
            );
        }
    }

    /// Y con la firma que el agente arma.
    ///
    /// `PortalDecision` recibe dos cadenas y **contesta** una: si contestara un
    /// booleano habría que convertir «todavía no se decidió» en un «no», y
    /// entonces lo que nunca se preguntó quedaría rechazado para siempre.
    /// `RecordPortalDecision` recibe dos cadenas y un booleano, y no contesta
    /// nada.
    #[test]
    fn los_metodos_del_portal_tienen_la_firma_que_el_agente_arma() {
        let xml = introspeccion();

        let consulta = bloque_del_metodo(&xml, vasak_permissions_protocol::PORTAL_DECISION_METHOD);
        assert_eq!(entradas(&consulta), vec!["s", "s"], "{consulta}");
        assert_eq!(salidas(&consulta), vec!["s"], "{consulta}");

        let anotar = bloque_del_metodo(
            &xml,
            vasak_permissions_protocol::RECORD_PORTAL_DECISION_METHOD,
        );
        assert_eq!(entradas(&anotar), vec!["s", "s", "b"], "{anotar}");
        assert!(salidas(&anotar).is_empty(), "{anotar}");
    }

    /// El método que lee la política sin preguntar existe y se llama como el
    /// módulo de WirePlumber cree.
    ///
    /// Ese módulo está escrito en C, no comparte nada de este código y lo
    /// nombra por una cadena. Un renombre de este lado compila perfecto y lo
    /// deja llamando a un método que no existe. Y como el módulo **falla
    /// cerrando**, eso no se vería como un error: se vería como la cámara
    /// apagada para todo el mundo, sin que nada diga por qué.
    #[test]
    fn la_consulta_sin_preguntar_se_llama_como_el_modulo_cree() {
        let xml = introspeccion();
        let metodo = vasak_permissions_protocol::QUERY_PERMISSION_FOR_METHOD;

        assert!(
            xml.contains(&format!(r#"<method name="{metodo}">"#)),
            "la interfaz no exporta {metodo}:\n{xml}"
        );
    }

    /// Y con la firma que el módulo arma: pid, instante de arranque y recurso;
    /// contesta una cadena.
    ///
    /// La cadena es a propósito y es la misma razón que en `PortalDecision`:
    /// si contestara un booleano habría que convertir «todavía no se decidió»
    /// en un «no», y se perdería la diferencia entre lo que la persona decidió
    /// y lo que nunca se le preguntó. El módulo trata las dos igual —niega—,
    /// pero la pantalla de Privacidad y seguridad no.
    ///
    /// El instante de arranque no es decorativo: es lo que impide que un pid
    /// reciclado apunte a otro programa entre que el cliente se conecta y que
    /// llega la consulta.
    #[test]
    fn la_consulta_sin_preguntar_tiene_la_firma_que_el_modulo_arma() {
        let xml = introspeccion();
        let bloque = bloque_del_metodo(
            &xml,
            vasak_permissions_protocol::QUERY_PERMISSION_FOR_METHOD,
        );

        assert_eq!(entradas(&bloque), vec!["u", "t", "s"], "{bloque}");
        assert_eq!(salidas(&bloque), vec!["s"], "{bloque}");
    }

    /// Y **no** se parece a `CheckPermissionFor`, que sí pregunta.
    ///
    /// Los dos toman pid y arranque, y confundirlos desde el módulo abriría un
    /// diálogo por cada cliente de PipeWire que se conecta — «¿le permitís la
    /// cámara a pactl?»—, que es justo lo que enseña a conceder sin leer. Se
    /// distinguen por la firma: el que pregunta toma además un `detail` para
    /// el diálogo y contesta un booleano.
    #[test]
    fn el_que_pregunta_y_el_que_no_no_se_pueden_confundir() {
        let xml = introspeccion();

        let pregunta = bloque_del_metodo(&xml, "CheckPermissionFor");
        let lee = bloque_del_metodo(
            &xml,
            vasak_permissions_protocol::QUERY_PERMISSION_FOR_METHOD,
        );

        assert_eq!(entradas(&pregunta), vec!["u", "t", "s", "s"], "{pregunta}");
        assert_eq!(salidas(&pregunta), vec!["b"], "{pregunta}");
        assert_ne!(entradas(&pregunta), entradas(&lee));
    }

    /// `RequestAgain` existe y se llama como las aplicaciones consumidoras creen.
    ///
    /// Lo llaman por su nombre en una cadena procesos que se compilan por
    /// separado —correo, calendario, contactos, escritorio—, así que un renombre
    /// de este lado compila perfecto y las deja llamando a un método que no
    /// existe.
    #[test]
    fn el_re_pedido_se_llama_como_los_consumidores_creen() {
        let xml = introspeccion();
        let metodo = vasak_permissions_protocol::REQUEST_AGAIN_METHOD;
        assert!(
            xml.contains(&format!(r#"<method name="{metodo}">"#)),
            "la interfaz no exporta {metodo}:\n{xml}"
        );
    }

    /// Y toma **sólo** el id del recurso, no contesta nada, y en particular **no
    /// toma un binario**.
    ///
    /// Esto es lo que prueba la propiedad de seguridad central: la identidad del
    /// llamante sale de la conexión, no de un parámetro, así que una aplicación
    /// no puede re-pedir por otra. Un parámetro `binary_path` aparecería acá como
    /// una segunda entrada `s`, y la prueba se caería.
    #[test]
    fn el_re_pedido_toma_solo_el_recurso_y_nada_de_binarios() {
        let xml = introspeccion();
        let bloque = bloque_del_metodo(&xml, vasak_permissions_protocol::REQUEST_AGAIN_METHOD);

        assert_eq!(
            entradas(&bloque),
            vec!["s"],
            "RequestAgain tiene que tomar sólo el id del recurso; un segundo \
             argumento sería un binario, y eso dejaría re-pedir por otro\n{bloque}"
        );
        assert!(
            salidas(&bloque).is_empty(),
            "RequestAgain no contesta nada\n{bloque}"
        );
    }

    fn bloque_del_metodo(xml: &str, metodo: &str) -> String {
        let inicio = xml
            .find(&format!(r#"<method name="{metodo}">"#))
            .unwrap_or_else(|| panic!("no está {metodo} en:\n{xml}"));
        let resto = &xml[inicio..];
        let fin = resto.find("</method>").expect("el método tiene cierre");
        resto[..fin].to_string()
    }

    fn argumentos(bloque: &str, direccion: &str) -> Vec<String> {
        bloque
            .lines()
            .filter(|l| l.contains(&format!(r#"direction="{direccion}""#)))
            .filter_map(|l| {
                let tras = l.split(r#"type=""#).nth(1)?;
                Some(tras.split('"').next()?.to_string())
            })
            .collect()
    }

    fn entradas(bloque: &str) -> Vec<String> {
        argumentos(bloque, "in")
    }

    fn salidas(bloque: &str) -> Vec<String> {
        argumentos(bloque, "out")
    }

    /// `QueryPermission` existe y se llama como `vasak-connect` cree.
    ///
    /// Lo llama por su nombre en una cadena un proceso que se compila por
    /// separado, así que un renombre de este lado compila perfecto y lo deja
    /// llamando a un método que no existe.
    #[test]
    fn la_lectura_del_permiso_propio_se_llama_como_los_consumidores_creen() {
        let xml = introspeccion();
        let metodo = vasak_permissions_protocol::QUERY_PERMISSION_METHOD;

        assert!(
            xml.contains(&format!(r#"<method name="{metodo}">"#)),
            "la interfaz no exporta {metodo}:\n{xml}"
        );
    }

    /// Con un solo argumento —el recurso— y una cadena de vuelta. Sin pid ni
    /// arranque: la identidad sale de la conexión, así que nadie puede leer por
    /// otro proceso por acá (para eso está `QueryPermissionFor`). Y la salida es
    /// una cadena y no un booleano, para no perder la diferencia entre `denied`
    /// y `unknown`.
    #[test]
    fn la_lectura_del_permiso_propio_tiene_la_firma_de_un_recurso_y_una_cadena() {
        let xml = introspeccion();
        let bloque = bloque_del_metodo(&xml, vasak_permissions_protocol::QUERY_PERMISSION_METHOD);

        assert_eq!(entradas(&bloque), vec!["s"], "{bloque}");
        assert_eq!(salidas(&bloque), vec!["s"], "{bloque}");
    }
}

#[cfg(test)]
mod tests_reask {
    use super::*;

    use std::time::Instant;

    use vasak_permissions_protocol::{Application, Decision, Provenance};

    use super::tests_interfaz::{par_de_conexiones, senales_en};

    /// Una conexión desechable para las pruebas que no miran la señal
    /// `PermissionChanged`: el otro extremo se va y la emisión falla sin
    /// consecuencias (`avisar_cambio` sólo registra el fallo).
    async fn conexion_de_prueba() -> Connection {
        par_de_conexiones().await.0
    }

    /// Un servicio con un almacén en un directorio temporal: `un_servicio`
    /// apunta a `/var/lib`, que no se puede escribir en una prueba.
    fn servicio_con_almacen(dir: &tempfile::TempDir) -> PermissionService {
        // Un directorio de perfiles aparte del almacén, vacío: los tests que
        // ejercen la reconciliación escriben ahí el perfil que quieren ver
        // retirar, sin tocar el `/etc/apparmor.d` real.
        let apparmor_dir = dir.path().join("apparmor.d");
        std::fs::create_dir_all(&apparmor_dir).unwrap();
        PermissionService {
            store: PolicyStore::at(dir.path().to_path_buf()),
            apparmor_dir,
            // El parser real por omisión (las pruebas que ejercen la
            // reconciliación lo pisan con un stub determinista).
            apparmor_parser: std::path::PathBuf::from("apparmor_parser"),
            agents: Arc::new(Mutex::new(AgentRegistry::default())),
            write_lock: Arc::new(Mutex::new(())),
            throttle: Arc::new(Mutex::new(PromptThrottle::default())),
            notices: Arc::new(Mutex::new(NoticeThrottle::default())),
            reask: Arc::new(Mutex::new(ReaskThrottle::default())),
            pendientes: Default::default(),
            enforcer: Arc::new(std::sync::Mutex::new(None)),
            red: Arc::new(std::sync::Mutex::new(Default::default())),
            barrido: Arc::new(std::sync::Mutex::new(())),
            modelo: firewall::conexiones::modelo_nuevo(),
            dominios: firewall::dominio::dominios_bloqueados_nuevo(Default::default()),
            dns: firewall::dns::modelo_dns_nuevo(),
            log: firewall::registro::nuevo(std::path::Path::new("/nonexistent"), false),
            generations: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    fn app(binary_path: &str) -> Application {
        Application {
            binary_path: binary_path.into(),
            display_name: "prueba".into(),
            provenance: Provenance::SystemInstalled,
        }
    }

    fn con_decision(
        service: &PermissionService,
        uid: u32,
        binary: &str,
        resource: &str,
        d: Decision,
    ) {
        let mut policy = service.store.load(uid).unwrap();
        policy.record(&app(binary), resource, d, true);
        service.store.save(uid, &policy).unwrap();
    }

    // ── QueryPermission: lectura pura del permiso propio ────────────────────

    const CONNECT: &str = "/usr/bin/vasak-connect";

    fn read(service: &PermissionService, binary: &str, resource: &str) -> String {
        service
            .read_own_decision(1000, binary, resource)
            .expect("la lectura tiene que contestar")
    }

    /// Cada decisión guardada vuelve con su cadena, y lo que nunca se decidió es
    /// `unknown` —no `denied`—: quien llama lo trata como negado, pero la pantalla
    /// de Privacidad y seguridad los muestra distinto.
    #[test]
    fn la_lectura_devuelve_lo_decidido_y_unknown_si_nunca_se_decidio() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        con_decision(&service, 1000, CONNECT, "camera", Decision::Allowed);
        con_decision(&service, 1000, CONNECT, "microphone", Decision::Denied);

        assert_eq!(read(&service, CONNECT, "camera"), "allowed");
        assert_eq!(read(&service, CONNECT, "microphone"), "denied");
        assert_eq!(read(&service, CONNECT, "network"), "unknown");
    }

    /// `input` lo puede pedir sólo `vasak-connect`: con una decisión `allowed`
    /// guardada, la lectura devuelve `allowed`.
    #[test]
    fn la_lectura_de_input_devuelve_allowed_para_vasak_connect_si_lo_permitio() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        con_decision(&service, 1000, CONNECT, "input", Decision::Allowed);

        assert_eq!(read(&service, CONNECT, "input"), "allowed");
    }

    /// La decisión se lee del usuario y del ejecutable del llamante, no de otros.
    #[test]
    fn la_lectura_no_mezcla_usuarios_ni_ejecutables() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        con_decision(&service, 1000, CONNECT, "camera", Decision::Allowed);

        assert_eq!(
            service.read_own_decision(1001, CONNECT, "camera").unwrap(),
            "unknown",
            "otro usuario no hereda la decisión"
        );
        assert_eq!(
            read(&service, "/usr/bin/otra-app", "camera"),
            "unknown",
            "otro ejecutable no hereda la decisión"
        );
    }

    /// Un recurso que el servicio no sabe hacer cumplir se rechaza, igual que en
    /// `CheckPermission`: no se contesta `unknown` a algo que nunca se va a decidir.
    #[test]
    fn la_lectura_rechaza_un_recurso_desconocido() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);

        assert!(service
            .read_own_decision(1000, CONNECT, "no-existe")
            .is_err());
    }

    /// Fuera del alcance declarado del llamante la respuesta es `denied`, aunque
    /// haya una decisión `Allowed` guardada a mano: el alcance manda.
    #[test]
    fn la_lectura_fuera_del_alcance_del_llamante_es_denied() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        // El gestor de archivos sólo puede pedir `account.drive`.
        let fm = "/usr/bin/vasak-file-manager";
        assert!(!vasak_permissions_protocol::may_request(fm, "camera"));
        con_decision(&service, 1000, fm, "camera", Decision::Allowed);

        assert_eq!(read(&service, fm, "camera"), "denied");
        // `input` sólo lo puede pedir vasak-connect.
        assert_eq!(read(&service, "/usr/bin/otra-app", "input"), "denied");
    }

    /// EL CENTRAL: el poll no audita. Un `unknown` es justo donde el camino que
    /// audita (`audit::registrar_el_intento`, que usa el chequeo de permisos)
    /// deja rastro —anota un bloqueo observado y la aplicación pasa a figurar en
    /// Privacidad y seguridad—; esta prueba compara `read_own_decision` contra
    /// ese camino, no contra `query_permission_for`; `vasak-connect` re-consulta en cada chequeo del KVM y no puede
    /// llenar la auditoría de bloqueos que nadie provocó.
    #[tokio::test]
    async fn el_poll_de_un_unknown_no_deja_rastro_pero_registrar_el_intento_si() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);

        for _ in 0..5 {
            assert_eq!(read(&service, CONNECT, "camera"), "unknown");
        }
        let policy = service.store.load(1000).unwrap();
        assert!(
            !policy.is_observed_block(CONNECT, "camera"),
            "el poll anotó un bloqueo observado"
        );
        assert_eq!(policy.decision(CONNECT, "camera"), Decision::Unknown);
        assert!(
            policy.entries().is_empty(),
            "el poll dejó la aplicación anotada: {:?}",
            policy.entries()
        );

        // Contraste, con el mismo almacén: lo que hace `registrar_el_intento` ante
        // un `unknown` sí deja rastro. Si esto no dejara nada, la ausencia de arriba no
        // probaría nada.
        crate::audit::registrar_el_intento(
            &service.store,
            &service.write_lock,
            1000,
            &app(CONNECT),
            "camera",
        )
        .await;
        let policy = service.store.load(1000).unwrap();
        assert!(policy.is_observed_block(CONNECT, "camera"));
        assert!(!policy.entries().is_empty());
    }

    /// Un poll no escribe nada en disco: el almacén queda byte a byte igual, con
    /// decisiones de por medio.
    #[test]
    fn el_poll_no_escribe_en_el_almacen() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        con_decision(&service, 1000, CONNECT, "camera", Decision::Allowed);
        let photo = |d: &std::path::Path| {
            let mut v: Vec<_> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| {
                    let e = e.unwrap();
                    (e.file_name(), std::fs::read(e.path()).ok())
                })
                .collect();
            v.sort();
            v
        };
        let before = photo(dir.path());

        for r in ["camera", "microphone", "network"] {
            read(&service, CONNECT, r);
        }

        assert_eq!(photo(dir.path()), before);
    }

    /// No arrastra H1 (#133): el poll no toca el mapa de generaciones. Una
    /// generación subida por un reset sigue igual, un `decide` en vuelo conserva su
    /// referencia pendiente, y no se crea ninguna entrada nueva por pollear.
    /// (La carrera de H1 en sí —un diálogo abierto contra un reset— no se prueba
    /// acá porque `QueryPermission` no abre diálogo ni toma el `write_lock`: esa
    /// parte la cubren las pruebas de `decide`.)
    #[test]
    fn el_poll_no_toca_las_generaciones_ni_las_referencias_pendientes() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let guard = service.capturar_generacion(1000, CONNECT, "camera");
        service.bump_generacion(1000, CONNECT, "camera");
        assert_eq!(service.generacion_actual(1000, CONNECT, "camera"), 1);

        for _ in 0..10 {
            read(&service, CONNECT, "camera");
            read(&service, CONNECT, "microphone");
        }

        assert_eq!(service.generacion_actual(1000, CONNECT, "camera"), 1);
        assert_eq!(service.generacion_actual(1000, CONNECT, "microphone"), 0);
        {
            let gens = service.generations.lock().unwrap();
            assert_eq!(gens.len(), 1, "el poll creó entradas de generación");
            let state = gens
                .get(&(1000, CONNECT.to_string(), "camera".to_string()))
                .unwrap();
            assert_eq!((state.valor, state.pendientes), (1, 1));
        }
        drop(guard);
        assert_eq!(service.generations.lock().unwrap().len(), 0);
    }

    /// El poll tampoco espera el `write_lock`: con una escritura de Configuración
    /// retenida, la lectura contesta igual. Lo que no se bloquea no puede quedar
    /// detrás de `apparmor_parser`.
    #[tokio::test]
    async fn el_poll_contesta_con_el_write_lock_retenido() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        con_decision(&service, 1000, CONNECT, "camera", Decision::Allowed);
        let _held = service.write_lock.lock().await;

        let r = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            read(&service, CONNECT, "camera")
        })
        .await
        .expect("la lectura esperó el write_lock");

        assert_eq!(r, "allowed");
    }

    /// (a) Tras un «denegado» recordado, el re-pedido deja el recurso en
    /// `Unknown` — que es, exactamente, lo que hace que el próximo chequeo vuelva
    /// a preguntar (ver las pruebas de `decide`/`policy`, donde `Unknown` es el
    /// único estado que abre el diálogo). Sin el cambio no habría cómo pasar de
    /// un rechazo recordado a una nueva pregunta por reintentar.
    #[tokio::test]
    async fn tras_un_denegado_recordado_el_recurso_vuelve_a_sin_decidir() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/usr/bin/vasak-connect";
        con_decision(&service, 1000, binary, "camera", Decision::Denied);

        service
            .reask(
                &conexion_de_prueba().await,
                1000,
                binary,
                "camera",
                Instant::now(),
            )
            .await
            .expect("el re-pedido tiene que pasar");

        assert_eq!(
            service.store.load(1000).unwrap().decision(binary, "camera"),
            Decision::Unknown,
            "unknown es lo que hace que el próximo chequeo vuelva a preguntar"
        );
    }

    /// (c) Nunca concede: sólo puede dejar un recurso en `Unknown`, nunca en
    /// `Allowed`. Ni partiendo de un «permitido» previo (que degrada a `Unknown`,
    /// no mantiene el permiso), ni partiendo de nada.
    #[tokio::test]
    async fn nunca_concede_solo_puede_dejar_sin_decidir() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/usr/bin/vasak-connect";

        // Partiendo de «permitido».
        con_decision(&service, 1000, binary, "camera", Decision::Allowed);
        service
            .reask(
                &conexion_de_prueba().await,
                1000,
                binary,
                "camera",
                Instant::now(),
            )
            .await
            .expect("pasa");
        assert_ne!(
            service.store.load(1000).unwrap().decision(binary, "camera"),
            Decision::Allowed,
            "el re-pedido no puede dejar un recurso permitido"
        );

        // Partiendo de nada: tampoco inventa un permiso.
        let service2 = servicio_con_almacen(&dir);
        service2
            .reask(
                &conexion_de_prueba().await,
                1001,
                binary,
                "microphone",
                Instant::now(),
            )
            .await
            .expect("pasa");
        assert_eq!(
            service2
                .store
                .load(1001)
                .unwrap()
                .decision(binary, "microphone"),
            Decision::Unknown,
            "sin decisión previa sigue en unknown, nunca allowed"
        );
    }

    /// (d) El techo corta el segundo re-pedido seguido, y un re-pedido cortado no
    /// cambia el estado: no puede usarse para machacar el diálogo.
    #[tokio::test]
    async fn el_techo_corta_el_segundo_re_pedido_seguido() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/usr/bin/vasak-connect";
        let ahora = Instant::now();

        con_decision(&service, 1000, binary, "camera", Decision::Denied);
        service
            .reask(&conexion_de_prueba().await, 1000, binary, "camera", ahora)
            .await
            .expect("el primero pasa");

        // Se vuelve a dejar un «denegado» para comprobar que el segundo no lo
        // toca.
        con_decision(&service, 1000, binary, "camera", Decision::Denied);
        let resultado = service
            .reask(&conexion_de_prueba().await, 1000, binary, "camera", ahora)
            .await;

        assert!(
            matches!(resultado, Err(FdoError::LimitsExceeded(_))),
            "el segundo seguido se corta, y con un error claro"
        );
        assert_eq!(
            service.store.load(1000).unwrap().decision(binary, "camera"),
            Decision::Denied,
            "un re-pedido cortado no puede cambiar el estado"
        );
    }

    /// (e) Un recurso fuera del alcance declarado da `AccessDenied`, igual que
    /// pedirlo de cero: el gestor de archivos sólo llega a los discos en la nube,
    /// así que no puede volver a pedir el correo.
    #[tokio::test]
    async fn un_recurso_fuera_de_alcance_da_access_denied() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);

        let resultado = service
            .reask(
                &conexion_de_prueba().await,
                1000,
                "/usr/bin/vasak-file-manager",
                "account.email",
                Instant::now(),
            )
            .await;

        assert!(
            matches!(resultado, Err(FdoError::AccessDenied(_))),
            "el gestor de archivos no puede re-pedir el correo"
        );
    }

    /// Un fuera-de-alcance no gasta cupo: se rechaza antes de tocar el techo, así
    /// que no puede dejar sin re-pedir a un recurso que sí estaba permitido pedir.
    #[tokio::test]
    async fn el_fuera_de_alcance_no_gasta_el_cupo() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let gestor = "/usr/bin/vasak-file-manager";
        let ahora = Instant::now();

        // Varios intentos fuera de alcance seguidos.
        for _ in 0..3 {
            assert!(service
                .reask(
                    &conexion_de_prueba().await,
                    1000,
                    gestor,
                    "account.email",
                    ahora
                )
                .await
                .is_err());
        }
        // El recurso que sí puede pedir se re-pide igual: el techo está intacto.
        service
            .reask(
                &conexion_de_prueba().await,
                1000,
                gestor,
                "account.drive",
                ahora,
            )
            .await
            .expect("un recurso en alcance se re-pide aunque antes se hayan rechazado otros");
    }

    /// El historial de correo entra por el mismo camino que el resto: la libreta
    /// lo re-pide, y ni ella pide `store.email` ni otra aplicación pide el
    /// historial.
    #[tokio::test]
    async fn el_historial_de_correo_solo_lo_re_pide_la_libreta() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let ahora = Instant::now();

        service
            .reask(
                &conexion_de_prueba().await,
                1000,
                "/usr/bin/vasak-contacts",
                "store.email.interactions",
                ahora,
            )
            .await
            .expect("la libreta re-pide el historial de correo");

        for (binario, recurso) in [
            ("/usr/bin/vasak-contacts", "store.email"),
            ("/usr/bin/vasak-contacts", "account.email"),
            ("/usr/bin/vasak-mail", "store.email.interactions"),
            ("/usr/bin/vasak-file-manager", "store.email.interactions"),
        ] {
            let resultado = service
                .reask(&conexion_de_prueba().await, 1000, binario, recurso, ahora)
                .await;
            assert!(
                matches!(resultado, Err(FdoError::AccessDenied(_))),
                "{binario} no tenía que poder re-pedir {recurso}: {resultado:?}"
            );
        }
    }

    /// El correo re-pide `store.email` (lo guardado) y nunca `account.email`
    /// (la contraseña de la casilla).
    #[tokio::test]
    async fn el_correo_re_pide_lo_guardado_y_no_la_casilla() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let ahora = Instant::now();

        service
            .reask(
                &conexion_de_prueba().await,
                1000,
                "/usr/bin/vasak-mail",
                "store.email",
                ahora,
            )
            .await
            .expect("el correo re-pide lo guardado");

        let resultado = service
            .reask(
                &conexion_de_prueba().await,
                1000,
                "/usr/bin/vasak-mail",
                "account.email",
                ahora,
            )
            .await;
        assert!(
            matches!(resultado, Err(FdoError::AccessDenied(_))),
            "el correo no tenía que poder re-pedir account.email: {resultado:?}"
        );
    }

    /// Un recurso desconocido se rechaza con `InvalidArgs`, antes que nada, igual
    /// que en `check_permission`.
    #[tokio::test]
    async fn un_recurso_desconocido_se_rechaza() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);

        let resultado = service
            .reask(
                &conexion_de_prueba().await,
                1000,
                "/usr/bin/vasak-connect",
                "no-existe",
                Instant::now(),
            )
            .await;
        assert!(matches!(resultado, Err(FdoError::InvalidArgs(_))));
    }

    /// `guardar_red` guarda la decisión, actualiza el conjunto de red cortada y
    /// resincroniza sin romperse cuando el cortafuegos no está cargado (el
    /// servicio de prueba lo tiene en `None`). `allowed=false` corta; `true`
    /// descorta. Es el cuerpo de la rama de red de `SetPermission`, sin el bus.
    #[tokio::test]
    async fn guardar_red_guarda_la_decision_y_mantiene_el_conjunto() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/home/x/a.AppImage";

        // Cortar: la decisión queda `Denied` y el binario entra al conjunto.
        service
            .guardar_red(1000, binary.into(), false)
            .await
            .expect("cortar la red tiene que guardar y sincronizar");
        assert_eq!(
            service
                .store
                .load(1000)
                .unwrap()
                .decision(binary, "network"),
            Decision::Denied
        );
        assert!(firewall::enrolar::esta_cortado(&service.red, 1000, binary));

        // Descortar: `Allowed` y fuera del conjunto.
        service
            .guardar_red(1000, binary.into(), true)
            .await
            .expect("descortar tiene que guardar y sincronizar");
        assert_eq!(
            service
                .store
                .load(1000)
                .unwrap()
                .decision(binary, "network"),
            Decision::Allowed
        );
        assert!(!firewall::enrolar::esta_cortado(&service.red, 1000, binary));
    }

    /// Y la red cortada guardada se relee al armar el conjunto inicial: es el
    /// recorrido entero del lado del almacén (guardar → red_cortada_inicial).
    #[tokio::test]
    async fn lo_cortado_se_relee_en_el_conjunto_inicial() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        service
            .guardar_red(1000, "/home/x/b.AppImage".into(), false)
            .await
            .expect("cortar");

        let red = service.store.red_cortada_inicial();
        assert!(red
            .get(&1000)
            .is_some_and(|s| s.contains("/home/x/b.AppImage")));
    }

    /// F4: en `SetPermission`, el corte de red sólo se aplica tras autorizar con
    /// polkit, y `guardar_red` recibe el uid del llamante identificado, nunca un
    /// pid ni un uid que venga del argumento D-Bus. Guarda estructural: no hay un
    /// bus en las pruebas, así que se vigila el orden en la fuente.
    #[test]
    fn el_corte_de_red_se_aplica_solo_tras_autorizar() {
        let completa = include_str!("main.rs");
        let fuente = completa.split("mod tests_reask").next().unwrap();
        let inicio = fuente
            .find("async fn set_permission(")
            .expect("set_permission");
        let cuerpo = &fuente[inicio..];
        let fin = cuerpo
            .find(
                "
    }
",
            )
            .expect("fin de set_permission");
        let cuerpo = &cuerpo[..fin];
        let autorizar = cuerpo
            .find("polkit::authorize(")
            .expect("polkit en set_permission");
        let llamada = cuerpo
            .find("self.guardar_red(")
            .expect("guardar_red en set_permission");
        assert!(autorizar < llamada, "guardar_red corre antes de polkit");
        assert!(
            cuerpo.contains("self.guardar_red(caller.uid,"),
            "el uid tiene que venir del llamante identificado"
        );
        // Ningún otro camino del servicio llega al cortafuegos sin pasar por acá.
        assert_eq!(fuente.matches("self.guardar_red(").count(), 1);
    }

    /// `guardar_dominio` guarda la regla, actualiza el modelo en memoria y
    /// resincroniza sin romperse con el cortafuegos en `None`. Es el cuerpo de
    /// `SetDomainRule` sin el bus. Prender agrega la regla; apagar la saca.
    #[tokio::test]
    async fn guardar_dominio_guarda_la_regla_y_mantiene_el_modelo() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/usr/bin/vasak-mail";

        service
            .guardar_dominio(
                &conexion_de_prueba().await,
                1000,
                binary.into(),
                "ads.com".into(),
                true,
            )
            .await
            .expect("prender la regla tiene que guardar y sincronizar");
        // Quedó en la política guardada.
        let reglas = service.store.load(1000).unwrap().domain_rules();
        assert!(reglas
            .iter()
            .any(|r| r.binary_path == binary && r.domain == "ads.com"));
        // Y en el modelo en memoria que consulta el cortafuegos.
        assert_eq!(
            firewall::dominio::dominios_de(&service.dominios, 1000, binary),
            ["ads.com".to_string()].into()
        );

        // Apagar la saca de los dos lados.
        service
            .guardar_dominio(
                &conexion_de_prueba().await,
                1000,
                binary.into(),
                "ads.com".into(),
                false,
            )
            .await
            .expect("apagar la regla tiene que guardar y sincronizar");
        assert!(service.store.load(1000).unwrap().domain_rules().is_empty());
        assert!(firewall::dominio::dominios_de(&service.dominios, 1000, binary).is_empty());
    }

    /// Pedir una regla que ya estaba como se pide no reescribe ni rompe: devuelve
    /// `Ok` sin tocar nada.
    #[tokio::test]
    async fn guardar_dominio_idempotente_no_rompe() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/usr/bin/vasak-mail";
        service
            .guardar_dominio(
                &conexion_de_prueba().await,
                1000,
                binary.into(),
                "ads.com".into(),
                true,
            )
            .await
            .expect("prender");
        // Prenderla de nuevo: Ok, sin cambios.
        service
            .guardar_dominio(
                &conexion_de_prueba().await,
                1000,
                binary.into(),
                "ads.com".into(),
                true,
            )
            .await
            .expect("idempotente");
        assert_eq!(service.store.load(1000).unwrap().domain_rules().len(), 1);
    }

    /// Una regla de dominio idempotente (ya estaba como se pide) no cambió nada, así
    /// que NO emite `PermissionChanged`: el suscriptor no tiene nada que refrescar.
    #[tokio::test]
    async fn una_regla_de_dominio_idempotente_no_emite_permission_changed() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/usr/bin/vasak-mail";
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);
        service
            .guardar_dominio(&servicio, 1000, binary.into(), "ads.com".into(), true)
            .await
            .expect("aplicar");
        service
            .guardar_dominio(&servicio, 1000, binary.into(), "ads.com".into(), true)
            .await
            .expect("repetir");
        let vistas = senales_en(flujo, &servicio).await;
        assert_eq!(
            vistas,
            vec![(1000, "network".to_string())],
            "sólo la primera aplicación emite; la repetida no"
        );
    }

    /// F4: en `SetDomainRule` la regla sólo se persiste tras autorizar con polkit, y
    /// `guardar_dominio` recibe el uid del llamante identificado, nunca uno de un
    /// argumento. Igual que la red, se vigila el orden en la fuente (no hay bus en
    /// las pruebas).
    #[test]
    fn la_regla_de_dominio_se_aplica_solo_tras_autorizar() {
        let completa = include_str!("main.rs");
        let fuente = completa.split("mod tests_reask").next().unwrap();
        let inicio = fuente
            .find("async fn set_domain_rule(")
            .expect("set_domain_rule");
        let cuerpo = &fuente[inicio..];
        let fin = cuerpo
            .find(
                "
    }
",
            )
            .expect("fin de set_domain_rule");
        let cuerpo = &cuerpo[..fin];
        let autorizar = cuerpo
            .find("polkit::authorize(")
            .expect("polkit en set_domain_rule");
        let llamada = cuerpo
            .find("self.guardar_dominio(")
            .expect("guardar_dominio en set_domain_rule");
        assert!(autorizar < llamada, "guardar_dominio corre tras polkit");
        assert!(
            cuerpo.contains("self.guardar_dominio(connection, caller.uid,"),
            "el uid tiene que venir del llamante identificado"
        );
        assert_eq!(fuente.matches("self.guardar_dominio(").count(), 1);
    }

    /// F4, la otra mitad: el llamante se identifica antes de autorizar, y la firma
    /// de `SetDomainRule`/`ListDomainRules` no ofrece un `uid` que el cliente pueda
    /// elegir.
    #[test]
    fn el_bloqueo_por_dominio_no_acepta_uid_del_cliente() {
        let completa = include_str!("main.rs");
        let fuente = completa.split("mod tests_reask").next().unwrap();
        for metodo in ["async fn set_domain_rule(", "async fn list_domain_rules("] {
            let desde = fuente.find(metodo).expect(metodo);
            let firma = &fuente[desde..desde + fuente[desde..].find(") ->").unwrap()];
            assert!(!firma.contains("uid"), "{metodo} recibe un uid: {firma}");
        }
        let desde = fuente.find("async fn set_domain_rule(").unwrap();
        let cuerpo = &fuente[desde..];
        assert!(
            cuerpo.find("caller_of(").unwrap() < cuerpo.find("polkit::authorize(").unwrap(),
            "hay que identificar al llamante antes de autorizar"
        );
    }

    /// `ListDomainRules` sólo lee la política del uid del llamante.
    #[test]
    fn listar_reglas_de_dominio_lee_solo_la_politica_del_llamante() {
        let completa = include_str!("main.rs");
        let fuente = completa.split("mod tests_reask").next().unwrap();
        let desde = fuente.find("async fn list_domain_rules(").unwrap();
        let cuerpo = &fuente[desde..];
        let cuerpo = &cuerpo[..cuerpo.find("\n    }\n").unwrap()];
        assert!(cuerpo.contains("self.store.load(caller.uid)"), "{cuerpo}");
        assert_eq!(cuerpo.matches(".load(").count(), 1);
    }

    /// Las reglas son por usuario: lo que prende el uid 1000 no aparece en la
    /// política ni en el modelo del uid 1001.
    #[tokio::test]
    async fn la_regla_de_un_usuario_no_se_ve_ni_aplica_a_otro() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/usr/bin/vasak-mail";
        service
            .guardar_dominio(
                &conexion_de_prueba().await,
                1000,
                binary.into(),
                "ads.com".into(),
                true,
            )
            .await
            .unwrap();

        assert_eq!(service.store.load(1000).unwrap().domain_rules().len(), 1);
        assert!(service.store.load(1001).unwrap().domain_rules().is_empty());
        assert!(firewall::dominio::dominios_de(&service.dominios, 1001, binary).is_empty());
    }

    /// Una decisión de consentimiento (second-screen, files, web…) no mueve el
    /// conjunto que AppArmor representa: no debe reaplicar ningún perfil. Con
    /// un grant de hardware ya decidido el conjunto no está vacío, así que sin
    /// el guard `aplicar` intentaría escribir en `/etc/apparmor.d` y fallaría
    /// (con el conjunto vacío haría «borrar si existe» y daría Ok en falso).
    #[tokio::test]
    async fn una_decision_de_consentimiento_no_reaplica_el_perfil() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let uid = 1000;
        let binary = "/usr/bin/vasak-connect";

        let mut policy = service.store.load(uid).unwrap();
        policy.record(&app(binary), "camera", Decision::Allowed, true);
        let antes = excepcion::permitidos_de(&policy, binary);
        assert!(!antes.is_empty(), "el grant de hardware tiene que contar");

        policy.record(&app(binary), "second-screen", Decision::Denied, true);
        let ahora = excepcion::permitidos_de(&policy, binary);
        assert_eq!(
            ahora, antes,
            "second-screen no cambia el conjunto de AppArmor"
        );

        service
            .reconciliar_excepcion(uid, binary, "second-screen", &policy, &ahora)
            .await
            .expect("sin cambio de conjunto no se toca el perfil");

        assert_eq!(
            service
                .store
                .load(uid)
                .unwrap()
                .decision(binary, "second-screen"),
            Decision::Denied,
            "la decisión de consentimiento queda guardada"
        );
    }

    /// El salteo es por recurso, no por «el conjunto no cambió»: un recurso de
    /// hardware (cámara) vive en el perfil de AppArmor, que es machine-wide y
    /// pudo quedar desincronizado con la decisión. Aunque `ahora == antes`,
    /// hay que reconciliar. Sin root ni `apparmor_parser`, `aplicar` falla: que
    /// la llamada devuelva error prueba que NO se quedó en «sólo guardar».
    /// Con el guard viejo (`if ahora == antes { save; return Ok }`) daba Ok.
    #[tokio::test]
    async fn un_recurso_de_hardware_reconcilia_el_perfil_aunque_el_conjunto_no_cambie() {
        use std::os::unix::fs::MetadataExt;
        let uid_actual = std::fs::metadata("/proc/self").map(|m| m.uid());
        // Como root `aplicar` escribiría un perfil real en /etc/apparmor.d y la
        // llamada podría salir bien, así que la prueba no distinguiría el guard
        // viejo del nuevo. Volver con éxito acá la dejaría pasar en falso: se
        // falla fuerte y se pide correrla sin privilegios (como lo hace el CI).
        assert_ne!(
            uid_actual.expect("no se pudo leer el uid propio"),
            0,
            "esta prueba exige correr SIN root: bajo root `aplicar` escribe en \
             /etc/apparmor.d y el resultado no demuestra nada"
        );
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let uid = 1000;
        let binary = "/usr/bin/vasak-connect";

        let mut policy = service.store.load(uid).unwrap();
        policy.record(&app(binary), "camera", Decision::Allowed, true);
        let antes = excepcion::permitidos_de(&policy, binary);
        assert_eq!(antes, vec![Resource::Camera]);

        policy.record(&app(binary), "camera", Decision::Allowed, true);
        let ahora = excepcion::permitidos_de(&policy, binary);
        assert_eq!(ahora, antes, "el conjunto no cambió");

        let resultado = service
            .reconciliar_excepcion(uid, binary, "camera", &policy, &ahora)
            .await;

        let error = resultado.expect_err("tenía que intentar aplicar el perfil, no sólo guardar");
        assert!(
            error.to_string().contains("no se pudo aplicar"),
            "falló por otra razón: {error}"
        );
    }

    /// #132: olvidar un programa con cámara concedida tiene que retirar su
    /// perfil de excepción de AppArmor, no sólo borrar la decisión. Hermética:
    /// el parser es un stub (`/bin/true`, descarga con éxito), así que no depende
    /// del `apparmor_parser` del sistema ni de correr con o sin root. Con el
    /// código viejo (`forget` + `save`) el perfil seguía en disco concediendo a
    /// nivel kernel.
    #[tokio::test]
    async fn olvidar_un_programa_con_camara_concedida_retira_su_perfil() {
        let dir = tempfile::tempdir().unwrap();
        let mut service = servicio_con_almacen(&dir);
        service.apparmor_parser = std::path::PathBuf::from("/bin/true");
        let uid = 1000;
        let binary = "/usr/bin/vasak-connect";

        let mut policy = service.store.load(uid).unwrap();
        policy.record(&app(binary), "camera", Decision::Allowed, true);
        service.store.save(uid, &policy).unwrap();
        let perfil = service.apparmor_dir.join(excepcion::nombre_de(binary));
        std::fs::write(&perfil, b"# perfil de excepcion de prueba\n").unwrap();

        service
            .olvidar_programa(&conexion_de_prueba().await, uid, binary)
            .await
            .expect("con el parser descargando bien, olvidar tiene que salir bien");

        assert!(
            !perfil.exists(),
            "el perfil de excepción tenía que retirarse"
        );
        let policy = service.store.load(uid).unwrap();
        assert_eq!(policy.decision(binary, "camera"), Decision::Unknown);
    }

    /// Concede `resource` a `binary` para `uid` y reconcilia el perfil igual que
    /// `set_permission` (política ya actualizada en memoria, `ahora` calculado
    /// desde ella). `reconciliar_excepcion` guarda la política.
    async fn conceder_y_reconciliar(
        service: &PermissionService,
        uid: u32,
        binary: &str,
        resource: &str,
    ) {
        let mut policy = service.store.load(uid).unwrap();
        policy.record(&app(binary), resource, Decision::Allowed, true);
        let ahora = excepcion::permitidos_de(&policy, binary);
        service
            .reconciliar_excepcion(uid, binary, resource, &policy, &ahora)
            .await
            .expect("con el parser stub, reconciliar tiene que salir bien");
    }

    /// #131: el perfil de AppArmor es machine-wide y engancha por ruta, sin
    /// dimensión por uid. Si dos usuarios conceden cosas distintas a la misma
    /// ruta, el perfil tiene que ser la UNIÓN: el segundo en editar no puede
    /// pisar el grant del primero. Hermética (parser stub `/bin/true`). Sin la
    /// unión, el perfil se recomputaba sólo desde la política de quien llamaba y
    /// la cámara de 1000 se perdía al conceder el micrófono 1001.
    #[tokio::test]
    async fn dos_usuarios_con_grants_distintos_dejan_el_perfil_con_la_union() {
        let dir = tempfile::tempdir().unwrap();
        let mut service = servicio_con_almacen(&dir);
        service.apparmor_parser = std::path::PathBuf::from("/bin/true");
        let binary = "/usr/bin/vasak-connect";

        conceder_y_reconciliar(&service, 1000, binary, "camera").await;
        conceder_y_reconciliar(&service, 1001, binary, "microphone").await;

        let perfil = service.apparmor_dir.join(excepcion::nombre_de(binary));
        let texto = std::fs::read_to_string(&perfil).expect("el perfil tiene que existir");
        assert!(
            !texto.contains("deny /dev/video"),
            "la cámara de 1000 se perdió al editar 1001:\n{texto}"
        );
        assert!(
            !texto.contains("deny /dev/snd/pcmC*D*c"),
            "el micrófono de 1001 no quedó concedido:\n{texto}"
        );
    }

    /// #131: olvidar el programa para un uid no retira un grant que otro uid
    /// todavía tiene sobre la misma ruta: el perfil sigue en pie y concede la
    /// cámara. Sin la unión, olvidar recomputaba un conjunto vacío y borraba el
    /// perfil de todos.
    #[tokio::test]
    async fn olvidar_conserva_el_perfil_si_otro_usuario_aun_concede() {
        let dir = tempfile::tempdir().unwrap();
        let mut service = servicio_con_almacen(&dir);
        service.apparmor_parser = std::path::PathBuf::from("/bin/true");
        let binary = "/usr/bin/vasak-connect";

        conceder_y_reconciliar(&service, 1000, binary, "camera").await;
        conceder_y_reconciliar(&service, 1001, binary, "camera").await;
        let perfil = service.apparmor_dir.join(excepcion::nombre_de(binary));
        assert!(perfil.exists(), "precondición: el perfil existe");

        service
            .olvidar_programa(&conexion_de_prueba().await, 1000, binary)
            .await
            .expect("olvidar tiene que salir bien");

        let texto = std::fs::read_to_string(&perfil)
            .expect("1001 todavía concede la cámara: el perfil no se podía borrar");
        assert!(
            !texto.contains("deny /dev/video"),
            "la cámara de 1001 se perdió al olvidar 1000:\n{texto}"
        );
        let de_1000 = service.store.load(1000).unwrap();
        assert_eq!(de_1000.decision(binary, "camera"), Decision::Unknown);
        let de_1001 = service.store.load(1001).unwrap();
        assert_eq!(de_1001.decision(binary, "camera"), Decision::Allowed);
    }

    /// #131: la política ilegible de otro uid no rompe la reconciliación: la
    /// unión la saltea y se conserva el grant de quien sí se puede leer.
    #[tokio::test]
    async fn la_politica_danada_de_otro_usuario_no_rompe_la_union() {
        let dir = tempfile::tempdir().unwrap();
        let mut service = servicio_con_almacen(&dir);
        service.apparmor_parser = std::path::PathBuf::from("/bin/true");
        let binary = "/usr/bin/vasak-connect";

        std::fs::write(service.store.directory().join("1001.json"), b"{ no es json").unwrap();
        conceder_y_reconciliar(&service, 1000, binary, "camera").await;

        let perfil = service.apparmor_dir.join(excepcion::nombre_de(binary));
        let texto = std::fs::read_to_string(&perfil).expect("el perfil tiene que existir");
        assert!(
            !texto.contains("deny /dev/video"),
            "la cámara de 1000 se perdió por el archivo dañado de 1001:\n{texto}"
        );

        service
            .olvidar_programa(&conexion_de_prueba().await, 1000, binary)
            .await
            .expect("el archivo dañado de 1001 no tiene que hacer fallar el olvido");
        assert!(
            !perfil.exists(),
            "1001 no concede nada legible: el perfil se retira"
        );
    }

    /// #131: si no se puede enumerar quién tiene política (el directorio del
    /// almacén ilegible), la reconciliación ABORTA antes de tocar el perfil. Seguir
    /// con una unión incompleta recomputaría desde menos uid de los que hay y
    /// pisaría el grant de otro. El parser es un stub que anota cada invocación:
    /// así se ve que no se aplicó nada, y no sólo que el archivo coincide (un
    /// guardado fallido restauraría el texto previo y lo taparía). Necesita correr
    /// SIN root, que ignora los permisos del directorio.
    #[tokio::test]
    async fn si_no_se_pueden_enumerar_los_uid_la_reconciliacion_no_toca_el_perfil() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        assert_ne!(
            std::fs::metadata("/proc/self")
                .expect("no se pudo leer el uid propio")
                .uid(),
            0,
            "esta prueba exige correr SIN root: root ignora los permisos del directorio"
        );
        let dir = tempfile::tempdir().unwrap();
        let aparte = tempfile::tempdir().unwrap();
        let mut service = servicio_con_almacen(&dir);
        // Perfiles y parser fuera del almacén: así el directorio ilegible sólo
        // afecta a la enumeración.
        service.apparmor_dir = aparte.path().join("apparmor.d");
        std::fs::create_dir_all(&service.apparmor_dir).unwrap();
        let registro = aparte.path().join("invocaciones.log");
        let parser = aparte.path().join("parser.sh");
        std::fs::write(
            &parser,
            format!("#!/bin/sh\necho \"$@\" >> {}\nexit 0\n", registro.display()),
        )
        .unwrap();
        std::fs::set_permissions(&parser, std::fs::Permissions::from_mode(0o755)).unwrap();
        service.apparmor_parser = parser;
        let binary = "/usr/bin/vasak-connect";

        // Perfil previo: la unión de la cámara de 1000 y el micrófono de 1001.
        conceder_y_reconciliar(&service, 1000, binary, "camera").await;
        conceder_y_reconciliar(&service, 1001, binary, "microphone").await;
        let perfil = service.apparmor_dir.join(excepcion::nombre_de(binary));
        let antes = std::fs::read_to_string(&perfil).unwrap();
        assert!(!antes.contains("deny /dev/video") && !antes.contains("deny /dev/snd/pcmC*D*c"));
        let _ = std::fs::remove_file(&registro);

        // 1000 vuelve a reconciliar su cámara con el almacén ilegible.
        let mut policy = service.store.load(1000).unwrap();
        policy.record(&app(binary), "camera", Decision::Allowed, true);
        let ahora = excepcion::permitidos_de(&policy, binary);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
        let resultado = service
            .reconciliar_excepcion(1000, binary, "camera", &policy, &ahora)
            .await;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        let error = resultado.expect_err("sin poder enumerar los uid, tiene que fallar");
        assert!(
            error.to_string().contains("enumerar"),
            "tenía que abortar por la enumeración, no por otra cosa: {error}"
        );
        assert!(
            !registro.exists(),
            "el parser no tenía que invocarse: el perfil no se toca"
        );
        assert_eq!(
            std::fs::read_to_string(&perfil).unwrap(),
            antes,
            "el perfil tenía que quedar exactamente como estaba"
        );
    }

    /// Si retirar el perfil falla (parser stub `/bin/false`), el olvido no se da
    /// por hecho: la política no queda a medias (decisión borrada con el perfil
    /// aún concediendo). Hermética, como la anterior.
    #[tokio::test]
    async fn si_no_se_puede_retirar_el_perfil_la_politica_no_queda_olvidada() {
        let dir = tempfile::tempdir().unwrap();
        let mut service = servicio_con_almacen(&dir);
        service.apparmor_parser = std::path::PathBuf::from("/bin/false");
        let uid = 1000;
        let binary = "/usr/bin/vasak-connect";

        let mut policy = service.store.load(uid).unwrap();
        policy.record(&app(binary), "camera", Decision::Allowed, true);
        service.store.save(uid, &policy).unwrap();
        let perfil = service.apparmor_dir.join(excepcion::nombre_de(binary));
        std::fs::write(&perfil, b"# perfil de excepcion de prueba\n").unwrap();

        assert!(service
            .olvidar_programa(&conexion_de_prueba().await, uid, binary)
            .await
            .is_err());

        let policy = service.store.load(uid).unwrap();
        assert_eq!(
            policy.decision(binary, "camera"),
            Decision::Allowed,
            "la decisión sigue en pie mientras el perfil no se pudo retirar"
        );
        assert!(
            perfil.exists(),
            "el perfil sigue en disco si no se pudo retirar"
        );
    }

    /// Contraprueba: un programa sin ningún recurso de hardware concedido no
    /// tiene excepción que retirar. Olvidar no toca el perfil (si lo hubiera,
    /// no es suyo) y sólo guarda: devuelve `Ok` y la política queda olvidada.
    #[tokio::test]
    async fn olvidar_un_programa_sin_hardware_concedido_no_toca_el_perfil() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let uid = 1000;
        let binary = "/usr/bin/vasak-connect";

        let mut policy = service.store.load(uid).unwrap();
        policy.record(&app(binary), "second-screen", Decision::Allowed, true);
        service.store.save(uid, &policy).unwrap();
        let perfil = service.apparmor_dir.join(excepcion::nombre_de(binary));
        std::fs::write(&perfil, b"# perfil ajeno\n").unwrap();

        service
            .olvidar_programa(&conexion_de_prueba().await, uid, binary)
            .await
            .expect("sin hardware concedido olvidar sólo guarda");

        let policy = service.store.load(uid).unwrap();
        assert_eq!(policy.decision(binary, "second-screen"), Decision::Unknown);
        assert_eq!(
            std::fs::read(&perfil).unwrap(),
            b"# perfil ajeno\n",
            "el perfil no se toca"
        );
    }

    /// Entrada no confiable por D-Bus: olvidar una clave de portal (no es una
    /// ruta absoluta) con cámara concedida. Una identidad de portal nunca tuvo
    /// perfil de AppArmor basado en rutas, así que `olvidar_programa` la
    /// saltea de la reconciliación: no escribe, no erra y no deja ningún
    /// archivo; sólo se olvida la decisión.
    #[tokio::test]
    async fn olvidar_una_clave_de_portal_con_camara_no_escribe_perfil_ni_falla() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let uid = 1000;
        let clave =
            vasak_permissions_protocol::portal_key("com.google.Chrome").expect("identidad válida");

        let mut policy = service.store.load(uid).unwrap();
        policy.record(&app(&clave), "camera", Decision::Allowed, true);
        service.store.save(uid, &policy).unwrap();
        assert_eq!(
            excepcion::permitidos_de(&service.store.load(uid).unwrap(), &clave),
            vec![Resource::Camera],
            "la clave de portal cuenta como grant de hardware, pero olvidar la saltea de la reconciliación"
        );

        service
            .olvidar_programa(&conexion_de_prueba().await, uid, &clave)
            .await
            .expect("una identidad de portal no tiene perfil que retirar");

        let policy = service.store.load(uid).unwrap();
        assert_eq!(policy.decision(&clave, "camera"), Decision::Unknown);
        assert_eq!(
            std::fs::read_dir(&service.apparmor_dir).unwrap().count(),
            0,
            "no queda ningún archivo de perfil"
        );
    }

    /// Borde que halló CodeRabbit: una identidad de portal con un `app_id` largo
    /// da un nombre de perfil mayor que `NAME_MAX` (255). Si olvidar intentara
    /// leer ese perfil, `std::fs::read` fallaría con `ENAMETOOLONG` y el olvido
    /// devolvería `Err`; una clave de portal no tiene perfil, así que sólo se
    /// guarda y da `Ok`.
    #[tokio::test]
    async fn olvidar_una_clave_de_portal_con_app_id_largo_no_falla_por_nombre_de_archivo() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let uid = 1000;
        let app_id = format!("com.{}", "a".repeat(251)); // 255 bytes, el máximo válido
        let clave = vasak_permissions_protocol::portal_key(&app_id).expect("identidad válida");
        assert!(
            excepcion::nombre_de(&clave).len() > 255,
            "el nombre de perfil supera NAME_MAX"
        );

        let mut policy = service.store.load(uid).unwrap();
        policy.record(&app(&clave), "camera", Decision::Allowed, true);
        service.store.save(uid, &policy).unwrap();

        service
            .olvidar_programa(&conexion_de_prueba().await, uid, &clave)
            .await
            .expect("olvidar una identidad de portal larga no debe fallar con ENAMETOOLONG");

        let policy = service.store.load(uid).unwrap();
        assert_eq!(policy.decision(&clave, "camera"), Decision::Unknown);
        assert_eq!(
            std::fs::read_dir(&service.apparmor_dir).unwrap().count(),
            0,
            "no queda ningún archivo de perfil"
        );
    }

    /// Agente falso: antes de contestar `true` al diálogo, anota algo en el
    /// almacén para el mismo ejecutable y recurso. Con `observado` simula al
    /// AUDIT de AppArmor (un bloqueo observado, no consentimiento); sin él,
    /// a Configuración (una decisión autoritativa que grabó `Denied` con
    /// `pregunto=false`, como lo hace la real).
    struct AgenteQueAnotaAntesDeResponder {
        almacen: PolicyStore,
        uid: u32,
        binary: String,
        recurso: &'static str,
        observado: bool,
    }

    #[zbus::interface(name = "ar.net.vasak.os.PermissionAgent")]
    impl AgenteQueAnotaAntesDeResponder {
        async fn request_permission(&self, _payload: &str) -> bool {
            let mut policy = self.almacen.load(self.uid).unwrap();
            if self.observado {
                policy.record_observed_block(&app(&self.binary), self.recurso);
            } else {
                policy.record(&app(&self.binary), self.recurso, Decision::Denied, false);
            }
            self.almacen.save(self.uid, &policy).unwrap();
            true
        }
    }

    /// Corre `decide` con el diálogo contestado `true` y devuelve lo que
    /// devolvió, la política resultante y el ejecutable del llamante.
    async fn decidir_con_anotacion_concurrente(
        recurso: &'static str,
        observado: bool,
    ) -> (bool, policy::UserPolicy, String) {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let uid = unsafe { libc::getuid() };
        let subject = PinnedCaller::capture(std::process::id(), uid).unwrap();
        let binary = subject.binary_path();

        // Conexión punto a punto entre el servicio y el agente falso: sin bus.
        let (lado_servicio, lado_agente) = tokio::net::UnixStream::pair().unwrap();
        let agente = AgenteQueAnotaAntesDeResponder {
            almacen: PolicyStore::at(dir.path().to_path_buf()),
            uid,
            binary: binary.clone(),
            recurso,
            observado,
        };
        let guid = zbus::Guid::generate();
        let (servidor, conexion) = tokio::try_join!(
            zbus::connection::Builder::unix_stream(lado_agente)
                .server(guid)
                .unwrap()
                .p2p()
                .serve_at("/agente", agente)
                .unwrap()
                .build(),
            zbus::connection::Builder::unix_stream(lado_servicio)
                .p2p()
                .build(),
        )
        .unwrap();
        service
            .agents
            .lock()
            .await
            .register(
                uid,
                vasak_permissions_protocol::AGENT_BINARY,
                ":1.99".into(),
                "/agente".into(),
            )
            .unwrap();

        assert_eq!(
            service.store.load(uid).unwrap().decision(&binary, recurso),
            Decision::Unknown,
            "arranca sin decidir, así que `decide` abre el diálogo"
        );

        let permitido = service
            .decide(&conexion, &subject, recurso, String::new())
            .await
            .unwrap();
        let politica = service.store.load(uid).unwrap();
        drop(servidor);
        (permitido, politica, binary)
    }

    fn pregunta(politica: &policy::UserPolicy, binary: &str) -> bool {
        politica
            .entries()
            .into_iter()
            .find(|e| e.application.binary_path == binary)
            .expect("el ejecutable tiene que estar anotado")
            .asks
    }

    /// Un `Denied` guardado mientras el diálogo estaba abierto sobrevive: la
    /// respuesta `Allow` del diálogo no lo pisa y la llamada pendiente devuelve
    /// lo guardado. Sin la revalidación bajo el lock, `decide` grababa `Allowed`
    /// encima y devolvía `true`.
    ///
    /// Configuración real graba con `pregunto=false`; el programa que preguntó
    /// tiene que quedar registrado como que consulta aunque se respete lo guardado.
    #[tokio::test]
    async fn una_decision_guardada_mientras_el_dialogo_esta_abierto_no_se_pisa() {
        let (permitido, politica, binary) =
            decidir_con_anotacion_concurrente("second-screen", false).await;

        assert!(
            !permitido,
            "la llamada pendiente tiene que devolver el Denied guardado"
        );
        assert_eq!(
            politica.decision(&binary, "second-screen"),
            Decision::Denied,
            "el Allow del diálogo no puede pisar el Denied guardado"
        );
        assert!(
            pregunta(&politica, &binary),
            "el programa preguntó: tiene que quedar anotado como que consulta"
        );
    }

    /// Un bloqueo OBSERVADO por el audit mientras el diálogo estaba abierto no es
    /// consentimiento: el «Permitir» del usuario gana y deja de ser observado.
    #[tokio::test]
    async fn un_bloqueo_observado_mientras_el_dialogo_esta_abierto_no_veta_el_permitir() {
        let (permitido, politica, binary) = decidir_con_anotacion_concurrente("camera", true).await;

        assert!(
            permitido,
            "el Permitir del usuario no lo veta un bloqueo observado"
        );
        assert_eq!(
            politica.decision(&binary, "camera"),
            Decision::Allowed,
            "queda lo que contestó el usuario"
        );
        assert!(
            !politica.is_observed_block(&binary, "camera"),
            "la decisión del usuario supersede la procedencia observada"
        );
        assert!(pregunta(&politica, &binary));
    }

    /// Cómo resetea el agente falso el recurso mientras su diálogo está abierto.
    #[derive(Clone, Copy)]
    enum ResetConcurrente {
        /// `RequestAgain`: el camino real de `reask`.
        VolverAPedir,
        /// `ForgetPermission`: olvida el programa entero (sin el polkit, que
        /// necesita un bus), subiendo la generación como lo hace el método real.
        OlvidarPrograma,
    }

    /// Agente falso: antes de contestar `true` al diálogo, resetea el recurso
    /// por el camino real que sube la generación, de modo que el almacén queda
    /// en `Unknown` (el valor con el que arrancó) pero el consentimiento que
    /// está por llegar ya es de una decisión anterior.
    struct AgenteQueResetea {
        servicio: Arc<PermissionService>,
        uid: u32,
        binary: String,
        recurso: &'static str,
        reset: ResetConcurrente,
        /// Si está, tras el reset toma el `write_lock` y se lo entrega a la
        /// prueba, que lo retiene mientras quiera: así la toma de `decide`
        /// después del diálogo queda demorada sin dormir.
        retener_lock: std::sync::Mutex<
            Option<tokio::sync::oneshot::Sender<tokio::sync::OwnedMutexGuard<()>>>,
        >,
    }

    #[zbus::interface(name = "ar.net.vasak.os.PermissionAgent")]
    impl AgenteQueResetea {
        async fn request_permission(&self, _payload: &str) -> bool {
            match self.reset {
                ResetConcurrente::VolverAPedir => {
                    self.servicio
                        .reask(
                            &conexion_de_prueba().await,
                            self.uid,
                            &self.binary,
                            self.recurso,
                            std::time::Instant::now(),
                        )
                        .await
                        .unwrap();
                }
                ResetConcurrente::OlvidarPrograma => {
                    self.servicio
                        .olvidar_programa(&conexion_de_prueba().await, self.uid, &self.binary)
                        .await
                        .unwrap();
                }
            }
            let entrega = self.retener_lock.lock().unwrap().take();
            if let Some(entrega) = entrega {
                let guarda = Arc::clone(&self.servicio.write_lock).lock_owned().await;
                let _ = entrega.send(guarda);
            }
            true
        }
    }

    /// Corre `decide` con el diálogo contestado `true` y un reset concurrente
    /// del recurso mientras está abierto. Devuelve lo que devolvió `decide` y la
    /// política resultante.
    async fn decidir_con_reset_concurrente(
        recurso: &'static str,
        reset: ResetConcurrente,
    ) -> (bool, policy::UserPolicy, String) {
        decidir_con_reset_y_lock(recurso, reset, false).await
    }

    /// Como [`decidir_con_reset_concurrente`]; con `retener_lock`, el
    /// `write_lock` queda tomado tras el reset y la prueba lo suelta recién
    /// después de mucha actividad sobre el mapa de generaciones, para que
    /// `decide` espere el lock un buen rato antes de revalidar.
    async fn decidir_con_reset_y_lock(
        recurso: &'static str,
        reset: ResetConcurrente,
        retener_lock: bool,
    ) -> (bool, policy::UserPolicy, String) {
        let dir = tempfile::tempdir().unwrap();
        let service = Arc::new(servicio_con_almacen(&dir));
        let uid = unsafe { libc::getuid() };
        let subject = PinnedCaller::capture(std::process::id(), uid).unwrap();
        let binary = subject.binary_path();

        let (lado_servicio, lado_agente) = tokio::net::UnixStream::pair().unwrap();
        let (entrega, recibe) = tokio::sync::oneshot::channel();
        let agente = AgenteQueResetea {
            servicio: service.clone(),
            uid,
            binary: binary.clone(),
            recurso,
            reset,
            retener_lock: std::sync::Mutex::new(retener_lock.then_some(entrega)),
        };
        let guid = zbus::Guid::generate();
        let (servidor, conexion) = tokio::try_join!(
            zbus::connection::Builder::unix_stream(lado_agente)
                .server(guid)
                .unwrap()
                .p2p()
                .serve_at("/agente", agente)
                .unwrap()
                .build(),
            zbus::connection::Builder::unix_stream(lado_servicio)
                .p2p()
                .build(),
        )
        .unwrap();
        service
            .agents
            .lock()
            .await
            .register(
                uid,
                vasak_permissions_protocol::AGENT_BINARY,
                ":1.99".into(),
                "/agente".into(),
            )
            .unwrap();

        assert_eq!(
            service.store.load(uid).unwrap().decision(&binary, recurso),
            Decision::Unknown,
            "arranca sin decidir, así que `decide` abre el diálogo"
        );

        let decidir = service.decide(&conexion, &subject, recurso, String::new());
        let demorar_el_lock = async {
            if !retener_lock {
                return;
            }
            // El agente ya reseteó y nos pasó el lock: `decide` no puede avanzar.
            let guarda = recibe.await.unwrap();
            for i in 0..200 {
                // Otros `decide` van y vienen sobre otras claves, y el reloj
                // pasa: nada de eso puede borrar la entrada del reset.
                drop(service.capturar_generacion(uid, &format!("/tmp/otro{i}"), "camera"));
                tokio::task::yield_now().await;
                assert_ne!(
                    service.generacion_actual(uid, &binary, recurso),
                    0,
                    "la generación subida por el reset sigue viva mientras `decide` espera"
                );
            }
            drop(guarda);
        };
        let (permitido, ()) = tokio::join!(decidir, demorar_el_lock);
        let permitido = permitido.unwrap();
        let politica = service.store.load(uid).unwrap();
        drop(servidor);
        (permitido, politica, binary)
    }

    /// Un re-pedido (`RequestAgain`) que corre mientras el diálogo está abierto
    /// deja el recurso en `Unknown`; la respuesta que llega después es de una
    /// decisión anterior y no se graba. Sin la generación, `decide` veía
    /// `Unknown` (la guarda de #130 sólo cubre `!= Unknown`) y grababa `Allowed`.
    #[tokio::test]
    async fn un_reset_mientras_el_dialogo_esta_abierto_descarta_la_respuesta_vieja() {
        let (permitido, politica, binary) =
            decidir_con_reset_concurrente("camera", ResetConcurrente::VolverAPedir).await;

        assert_eq!(
            politica.decision(&binary, "camera"),
            Decision::Unknown,
            "la respuesta del diálogo viejo no puede grabarse tras el reset"
        );
        assert!(
            !permitido,
            "la llamada pendiente no puede conceder con una respuesta descartada"
        );
    }

    /// Lo mismo cuando el reset es `ForgetPermission`: olvidar el programa
    /// entero invalida el diálogo abierto de cualquiera de sus recursos.
    #[tokio::test]
    async fn olvidar_el_programa_mientras_el_dialogo_esta_abierto_descarta_la_respuesta_vieja() {
        let (permitido, politica, binary) =
            decidir_con_reset_concurrente("camera", ResetConcurrente::OlvidarPrograma).await;

        assert_eq!(
            politica.decision(&binary, "camera"),
            Decision::Unknown,
            "la respuesta del diálogo viejo no puede grabarse tras olvidar el programa"
        );
        assert!(!permitido);
    }

    /// La demora del `write_lock` no reabre el bug: la espera tras el diálogo no
    /// tiene techo (otra operación de Configuración puede retenerlo), y aun así
    /// la respuesta vieja se descarta porque la generación subida por el reset
    /// sigue viva mientras `decide` está en vuelo.
    #[tokio::test]
    async fn la_espera_del_lock_tras_el_dialogo_no_deja_pasar_la_respuesta_vieja() {
        let (permitido, politica, binary) =
            decidir_con_reset_y_lock("camera", ResetConcurrente::VolverAPedir, true).await;

        assert_eq!(
            politica.decision(&binary, "camera"),
            Decision::Unknown,
            "con el lock contendido igual se descarta la respuesta vieja"
        );
        assert!(!permitido);
    }

    /// Lo mismo con el olvido del programa entero.
    #[tokio::test]
    async fn la_espera_del_lock_tras_olvidar_el_programa_no_deja_pasar_la_respuesta_vieja() {
        let (permitido, politica, binary) =
            decidir_con_reset_y_lock("camera", ResetConcurrente::OlvidarPrograma, true).await;

        assert_eq!(politica.decision(&binary, "camera"), Decision::Unknown);
        assert!(!permitido);
    }

    /// Invariante del contador de pendientes: mientras un `decide` sigue en
    /// vuelo (la guarda viva), la generación subida por un reset no se pierde por
    /// más accesos que haya; al terminar, la entrada se saca y el mapa queda
    /// acotado a los `decide` en vuelo, sin reloj de por medio.
    #[test]
    fn la_generacion_sobrevive_mientras_hay_un_decide_en_vuelo_y_se_saca_despues() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let (uid, exe) = (1000, "/usr/bin/vasak-connect");

        let guarda = service.capturar_generacion(uid, exe, "camera");
        assert_eq!(guarda.base, 0);

        service.bump_generacion(uid, exe, "camera");
        for i in 0..100 {
            // Otros accesos y otros `decide` pasan entremedio.
            drop(service.capturar_generacion(uid, &format!("/tmp/x{i}"), "camera"));
            service.bump_generacion(uid, &format!("/tmp/y{i}"), "camera");
            assert_eq!(service.generacion_actual(uid, exe, "camera"), 1);
        }
        assert_ne!(service.generacion_actual(uid, exe, "camera"), guarda.base);

        // Un reset sin ningún `decide` en vuelo no deja basura en el mapa.
        service.bump_generacion(uid, "/tmp/sin-dialogo", "camera");
        service.bump_generaciones_de(uid, "/tmp/sin-dialogo");
        assert_eq!(service.generations.lock().unwrap().len(), 1);

        // Un segundo `decide` sobre la misma clave: que el primero termine no
        // puede sacar la entrada ni borrar el reset que el segundo todavía tiene
        // que ver.
        let otra = service.capturar_generacion(uid, exe, "camera");
        assert_eq!(otra.base, 1);
        drop(guarda);
        assert_eq!(service.generacion_actual(uid, exe, "camera"), 1);

        drop(otra);
        assert_eq!(
            service.generations.lock().unwrap().len(),
            0,
            "sin `decide` en vuelo el mapa queda vacío"
        );
    }

    /// El mensaje de error tras un `save` fallido avisa que el perfil pudo
    /// quedar aplicado sólo si además falló restaurarlo.
    #[test]
    fn el_error_tras_un_save_fallido_avisa_si_el_perfil_pudo_quedar_aplicado() {
        let con_fallo = error_tras_save_fallido("disco lleno", true);
        assert!(
            con_fallo.contains("pudo quedar aplicado"),
            "no avisa del perfil: {con_fallo}"
        );
        assert!(con_fallo.contains("disco lleno"));
        assert_eq!(error_tras_save_fallido("disco lleno", false), "disco lleno");
    }

    /// El salteo de `reconciliar_excepcion` se decide por recurso, y eso no
    /// depende del usuario que corre la prueba: los de hardware viven en el
    /// perfil, los de consentimiento no.
    #[test]
    fn solo_los_recursos_de_hardware_afectan_el_perfil() {
        assert!(excepcion::afecta_el_perfil("camera"));
        assert!(!excepcion::afecta_el_perfil("second-screen"));
        assert!(!excepcion::afecta_el_perfil("recurso-inexistente"));
    }

    /// Corre la prueba de punta a punta de la delegación de `input` en un
    /// proceso hijo con `VASAK_PERMISSIONS_TEST_ROOT`: esa variable hace que un
    /// delegado y un requester se reconozcan por nombre de archivo, y fijarla en
    /// este proceso alteraría a las demás pruebas (que corren en paralelo).
    const NOMBRE_DE_LA_PRUEBA_DE_DELEGACION: &str =
        "la_delegacion_no_puede_originar_el_consentimiento_de_input";

    /// Un recurso acotado a un único consumidor (`input`, del KVM) sólo lo pide
    /// su requester directo por `CheckPermission`. Un delegado admitido que
    /// pregunta por `input` a nombre del PID real de vasak-connect por
    /// `CheckPermissionFor` tiene que recibir `AccessDenied`, sin diálogo.
    ///
    /// Sin la guarda, esa llamada llegaba a `decide`, que abre el diálogo de
    /// consentimiento —acá, sin agente, contesta `false`— y devuelve `Ok(false)`:
    /// un delegado podía así disparar el diálogo y front-runear la decisión que
    /// el requester real reusa. El error distingue las dos conductas.
    ///
    /// Se ejercita por un bus privado de verdad: `check_permission_for` fija al
    /// llamante por el PID que le informa el bus, y no hay forma de llamarlo sin
    /// uno. El delegado es un `dbus-send` copiado como `vasak-accounts` y el
    /// sujeto, un `sleep` copiado como `vasak-connect`.
    #[tokio::test]
    async fn la_delegacion_no_puede_originar_el_consentimiento_de_input() {
        use std::io::BufRead;
        use std::os::unix::fs::PermissionsExt;

        if std::env::var_os("VASAK_PERMISSIONS_TEST_ROOT").is_none() {
            // Proceso padre: relanza esta misma prueba con la variable puesta y
            // exige que haya corrido de verdad (no un filtro que no encontró nada).
            let dir = tempfile::tempdir().unwrap();
            let propio = module_path!().split_once("::").unwrap().1;
            let salida = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    &format!("{propio}::{NOMBRE_DE_LA_PRUEBA_DE_DELEGACION}"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("VASAK_PERMISSIONS_TEST_ROOT", dir.path())
                .output()
                .unwrap();
            let texto = format!(
                "{}\n{}",
                String::from_utf8_lossy(&salida.stdout),
                String::from_utf8_lossy(&salida.stderr)
            );
            assert!(salida.status.success(), "la prueba hija falló:\n{texto}");
            assert!(texto.contains("1 passed"), "la hija no corrió:\n{texto}");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let copiar = |origen: &str, nombre: &str| {
            let destino = dir.path().join(nombre);
            std::fs::copy(origen, &destino).unwrap();
            std::fs::set_permissions(&destino, std::fs::Permissions::from_mode(0o755)).unwrap();
            destino
        };
        let delegado = copiar("/usr/bin/dbus-send", "vasak-accounts");
        let requester = copiar("/usr/bin/sleep", "vasak-connect");

        // Bus privado y hermético: una sola dirección, sin servicios ajenos.
        let socket = dir.path().join("bus");
        let config = dir.path().join("bus.conf");
        std::fs::write(
            &config,
            format!(
                "<busconfig><type>session</type><listen>unix:path={}</listen>\
                 <auth>EXTERNAL</auth><policy context=\"default\">\
                 <allow send_destination=\"*\" eavesdrop=\"true\"/>\
                 <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>",
                socket.display()
            ),
        )
        .unwrap();
        let mut bus = std::process::Command::new("dbus-daemon")
            .args(["--nofork", "--print-address=1", "--config-file"])
            .arg(&config)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("hace falta dbus-daemon");
        let mut direccion = String::new();
        std::io::BufReader::new(bus.stdout.take().unwrap())
            .read_line(&mut direccion)
            .unwrap();
        let direccion = direccion.trim().to_string();

        // El proceso por el que se pregunta: el «vasak-connect» real.
        let mut sujeto = std::process::Command::new(&requester)
            .arg("60")
            .spawn()
            .unwrap();
        let pid = sujeto.id();
        let inicio = polkit::start_time_of(pid).unwrap();

        let servicio = servicio_con_almacen(&dir);
        let _conexion = zbus::connection::Builder::address(direccion.as_str())
            .unwrap()
            .name(vasak_permissions_protocol::SERVICE_NAME)
            .unwrap()
            .serve_at(vasak_permissions_protocol::SERVICE_PATH, servicio)
            .unwrap()
            .build()
            .await
            .unwrap();

        let respuesta = tokio::process::Command::new(&delegado)
            // `--session` y no `--address`: con éste `dbus-send` no se registra
            // en el bus (no manda `Hello`) y el bus le niega todo.
            .env("DBUS_SESSION_BUS_ADDRESS", &direccion)
            .arg("--session")
            .arg("--print-reply")
            .arg(format!(
                "--dest={}",
                vasak_permissions_protocol::SERVICE_NAME
            ))
            .arg(vasak_permissions_protocol::SERVICE_PATH)
            .arg(format!(
                "{}.CheckPermissionFor",
                vasak_permissions_protocol::SERVICE_INTERFACE
            ))
            .arg(format!("uint32:{pid}"))
            .arg(format!("uint64:{inicio}"))
            .arg("string:input")
            .arg("string:")
            .output()
            .await
            .unwrap();

        let _ = sujeto.kill();
        let _ = sujeto.wait();
        let _ = bus.kill();
        let _ = bus.wait();

        let texto = format!(
            "{}\n{}",
            String::from_utf8_lossy(&respuesta.stdout),
            String::from_utf8_lossy(&respuesta.stderr)
        );
        assert!(
            texto.contains("org.freedesktop.DBus.Error.AccessDenied"),
            "un delegado pudo originar el consentimiento de `input` por \
             delegación (se esperaba AccessDenied):\n{texto}"
        );
    }

    const NOMBRE_DE_LA_PRUEBA_DE_CONSULTA_DELEGADA: &str =
        "la_consulta_delegada_de_input_se_niega_sin_anotar_un_bloqueo";

    /// `QueryPermissionFor` es de sólo lectura, salvo por una rama: si lo
    /// consultado está `Unknown`, anota un bloqueo OBSERVADO (`Denied`) sobre el
    /// sujeto. Para `input`, un delegado admitido del mismo usuario podía así
    /// apuntar al PID real de vasak-connect y dejarle grabado un bloqueo que
    /// después corta su diálogo de consentimiento real (lo honra `decide`).
    ///
    /// Tiene que valer: la consulta delegada de `input` se niega con
    /// `AccessDenied` y el almacén queda intacto (sin decisión ni
    /// `observed_block`); y la de un recurso que no es de consumidor único
    /// (`camera`) sigue contestando lo decidido. Sin la guarda, la primera
    /// devolvía `unknown` y dejaba `input` en `Denied` observado.
    ///
    /// Mismo andamiaje que la prueba de `CheckPermissionFor`: bus privado de
    /// verdad, delegado `dbus-send` copiado como `vasak-accounts` y sujeto
    /// `sleep` copiado como `vasak-connect`, en un hijo con
    /// `VASAK_PERMISSIONS_TEST_ROOT`.
    #[tokio::test]
    async fn la_consulta_delegada_de_input_se_niega_sin_anotar_un_bloqueo() {
        use std::io::BufRead;
        use std::os::unix::fs::PermissionsExt;

        if std::env::var_os("VASAK_PERMISSIONS_TEST_ROOT").is_none() {
            let dir = tempfile::tempdir().unwrap();
            let propio = module_path!().split_once("::").unwrap().1;
            let salida = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    &format!("{propio}::{NOMBRE_DE_LA_PRUEBA_DE_CONSULTA_DELEGADA}"),
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("VASAK_PERMISSIONS_TEST_ROOT", dir.path())
                .output()
                .unwrap();
            let texto = format!(
                "{}\n{}",
                String::from_utf8_lossy(&salida.stdout),
                String::from_utf8_lossy(&salida.stderr)
            );
            assert!(salida.status.success(), "la prueba hija falló:\n{texto}");
            assert!(texto.contains("1 passed"), "la hija no corrió:\n{texto}");
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let copiar = |origen: &str, nombre: &str| {
            let destino = dir.path().join(nombre);
            std::fs::copy(origen, &destino).unwrap();
            std::fs::set_permissions(&destino, std::fs::Permissions::from_mode(0o755)).unwrap();
            destino
        };
        let delegado = copiar("/usr/bin/dbus-send", "vasak-accounts");
        let requester = copiar("/usr/bin/sleep", "vasak-connect");

        let socket = dir.path().join("bus");
        let config = dir.path().join("bus.conf");
        std::fs::write(
            &config,
            format!(
                "<busconfig><type>session</type><listen>unix:path={}</listen>\
                 <auth>EXTERNAL</auth><policy context=\"default\">\
                 <allow send_destination=\"*\" eavesdrop=\"true\"/>\
                 <allow eavesdrop=\"true\"/><allow own=\"*\"/></policy></busconfig>",
                socket.display()
            ),
        )
        .unwrap();
        let mut bus = std::process::Command::new("dbus-daemon")
            .args(["--nofork", "--print-address=1", "--config-file"])
            .arg(&config)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("hace falta dbus-daemon");
        let mut direccion = String::new();
        std::io::BufReader::new(bus.stdout.take().unwrap())
            .read_line(&mut direccion)
            .unwrap();
        let direccion = direccion.trim().to_string();

        let mut sujeto = std::process::Command::new(&requester)
            .arg("60")
            .spawn()
            .unwrap();
        let pid = sujeto.id();
        let inicio = polkit::start_time_of(pid).unwrap();
        let uid = unsafe { libc::geteuid() };
        let binario = requester.to_string_lossy().to_string();

        // `camera` ya decidida; `input` sin decidir (no figura en el almacén).
        let servicio = servicio_con_almacen(&dir);
        con_decision(&servicio, uid, &binario, "camera", Decision::Allowed);
        let almacen = PolicyStore::at(dir.path().to_path_buf());

        let _conexion = zbus::connection::Builder::address(direccion.as_str())
            .unwrap()
            .name(vasak_permissions_protocol::SERVICE_NAME)
            .unwrap()
            .serve_at(vasak_permissions_protocol::SERVICE_PATH, servicio)
            .unwrap()
            .build()
            .await
            .unwrap();

        let consultar = |recurso: &'static str| {
            let mut orden = tokio::process::Command::new(&delegado);
            orden
                .env("DBUS_SESSION_BUS_ADDRESS", &direccion)
                .arg("--session")
                .arg("--print-reply")
                .arg(format!(
                    "--dest={}",
                    vasak_permissions_protocol::SERVICE_NAME
                ))
                .arg(vasak_permissions_protocol::SERVICE_PATH)
                .arg(format!(
                    "{}.QueryPermissionFor",
                    vasak_permissions_protocol::SERVICE_INTERFACE
                ))
                .arg(format!("uint32:{pid}"))
                .arg(format!("uint64:{inicio}"))
                .arg(format!("string:{recurso}"));
            async move {
                let salida = orden.output().await.unwrap();
                format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&salida.stdout),
                    String::from_utf8_lossy(&salida.stderr)
                )
            }
        };

        let sobre_input = consultar("input").await;
        let sobre_camera = consultar("camera").await;

        let _ = sujeto.kill();
        let _ = sujeto.wait();
        let _ = bus.kill();
        let _ = bus.wait();

        assert!(
            sobre_input.contains("org.freedesktop.DBus.Error.AccessDenied"),
            "la consulta delegada de `input` debía negarse con AccessDenied:\n{sobre_input}"
        );
        let politica = almacen.load(uid).unwrap();
        assert_eq!(
            politica.decision(&binario, "input"),
            Decision::Unknown,
            "la consulta delegada dejó una decisión grabada para `input`"
        );
        assert!(
            !politica.is_observed_block(&binario, "input"),
            "la consulta delegada anotó un bloqueo observado sobre `input` del sujeto"
        );

        // No se sobre-rechaza: un recurso que no es de consumidor único sigue
        // contestando lo decidido.
        assert!(
            sobre_camera.contains("string \"allowed\""),
            "la consulta delegada de `camera` debía seguir contestando `allowed`:\n{sobre_camera}"
        );
    }

    // ── PermissionChanged en cada camino que muta un permiso (#4) ─────────────
    //
    // Cada prueba corre el camino real del servicio sobre una conexión punto a
    // punto y mira qué señales `PermissionChanged` le llegan al otro extremo.

    /// Concede cámara a `binary` con el parser de AppArmor en stub, para poder
    /// olvidar sin tocar el sistema.
    fn servicio_con_parser_stub(dir: &tempfile::TempDir) -> PermissionService {
        let mut service = servicio_con_almacen(dir);
        service.apparmor_parser = std::path::PathBuf::from("/bin/true");
        service
    }

    /// Bloqueante 1: olvidar un programa con la cámara concedida avisa de la
    /// cámara. Sin el fix `ForgetPermission` no emitía nada y un consumidor que
    /// cacheaba la concesión seguía actuando sobre un permiso revocado.
    #[tokio::test]
    async fn olvidar_un_programa_con_camara_concedida_emite_permission_changed() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_parser_stub(&dir);
        let binary = "/usr/bin/vasak-connect";
        con_decision(&service, 1000, binary, "camera", Decision::Allowed);
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .olvidar_programa(&servicio, 1000, binary)
            .await
            .expect("olvidar tiene que salir bien");

        assert_eq!(
            senales_en(flujo, &servicio).await,
            vec![(1000, "camera".to_string())]
        );
    }

    /// Olvidar emite uno por recurso que tenía decisión (permitido o denegado,
    /// de hardware o no) y ninguno por uno que estaba en `Unknown`.
    #[tokio::test]
    async fn olvidar_un_programa_emite_uno_por_recurso_con_decision_y_ninguno_por_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_parser_stub(&dir);
        let binary = "/usr/bin/vasak-connect";
        con_decision(&service, 1000, binary, "camera", Decision::Allowed);
        con_decision(&service, 1000, binary, "microphone", Decision::Denied);
        con_decision(&service, 1000, binary, "second-screen", Decision::Allowed);
        con_decision(&service, 1000, binary, "input", Decision::Unknown);
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .olvidar_programa(&servicio, 1000, binary)
            .await
            .expect("olvidar tiene que salir bien");

        let mut vistas = senales_en(flujo, &servicio).await;
        vistas.sort();
        assert_eq!(
            vistas,
            vec![
                (1000, "camera".to_string()),
                (1000, "microphone".to_string()),
                (1000, "second-screen".to_string()),
            ],
            "uno por recurso decidido, ninguno por `input` (Unknown)"
        );
    }

    /// Un programa sin decisiones no tiene nada que revocar: no avisa.
    #[tokio::test]
    async fn olvidar_un_programa_sin_decisiones_no_emite() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_parser_stub(&dir);
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .olvidar_programa(&servicio, 1000, "/usr/bin/vasak-connect")
            .await
            .expect("olvidar un programa desconocido no falla");

        assert!(senales_en(flujo, &servicio).await.is_empty());
    }

    /// Si olvidar no se pudo persistir, no hay cambio que avisar.
    #[tokio::test]
    async fn olvidar_un_programa_que_no_se_pudo_guardar_no_emite() {
        let dir = tempfile::tempdir().unwrap();
        let mut service = servicio_con_almacen(&dir);
        // Parser que falla: la reconciliación de la excepción de cámara devuelve Err.
        service.apparmor_parser = std::path::PathBuf::from("/bin/false");
        let binary = "/usr/bin/vasak-connect";
        con_decision(&service, 1000, binary, "camera", Decision::Allowed);
        let perfil = service.apparmor_dir.join(excepcion::nombre_de(binary));
        std::fs::write(&perfil, b"# perfil de prueba\n").unwrap();
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        let resultado = service.olvidar_programa(&servicio, 1000, binary).await;

        assert!(resultado.is_err(), "con el parser fallando, olvidar falla");
        assert!(
            senales_en(flujo, &servicio).await.is_empty(),
            "un olvido que falló no puede avisar de un cambio"
        );
    }

    /// Olvidar el programa entero SÍ emite `network` (#143): el olvido ahora
    /// reconcilia el cortafuegos, así que el aviso es fiel (el suscriptor ve
    /// `Unknown` con la red ya descortada) y `vasak-connect` re-consulta sobre un
    /// estado consistente. Con el `continue` que suprimía `network`, sólo llegaba
    /// la cámara.
    #[tokio::test]
    async fn olvidar_un_programa_emite_permission_changed_de_network() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_parser_stub(&dir);
        let binary = "/usr/bin/vasak-connect";
        con_decision(&service, 1000, binary, "camera", Decision::Allowed);
        con_decision(&service, 1000, binary, "network", Decision::Denied);
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .olvidar_programa(&servicio, 1000, binary)
            .await
            .expect("olvidar tiene que salir bien");

        let mut vistas = senales_en(flujo, &servicio).await;
        vistas.sort();
        assert_eq!(
            vistas,
            vec![(1000, "camera".to_string()), (1000, "network".to_string())],
            "avisa de la cámara y también de `network`"
        );
    }

    /// #143, funcional: olvidar un programa con la red denegada y cortada tiene
    /// que retirar el corte, no sólo dejar la decisión en `Unknown`. Sin el fix la
    /// política quedaba en `Unknown` pero el conjunto del cortafuegos seguía
    /// cortando.
    #[tokio::test]
    async fn olvidar_un_programa_con_red_denegada_retira_el_corte() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_parser_stub(&dir);
        let binary = "/home/x/e.AppImage";
        service
            .guardar_red(1000, binary.into(), false)
            .await
            .unwrap();
        assert!(firewall::enrolar::esta_cortado(&service.red, 1000, binary));
        let (servicio, _oyente) = par_de_conexiones().await;

        service
            .olvidar_programa(&servicio, 1000, binary)
            .await
            .expect("olvidar tiene que salir bien");

        let policy = service.store.load(1000).unwrap();
        assert_eq!(policy.decision(binary, "network"), Decision::Unknown);
        assert!(
            !firewall::enrolar::esta_cortado(&service.red, 1000, binary),
            "olvidar tenía que retirar el corte de red"
        );
    }

    /// #143, combinada: red `Denied` y cámara concedida. Se retira el perfil de
    /// AppArmor, se retira el corte y se avisa de ambos recursos.
    #[tokio::test]
    async fn olvidar_un_programa_con_red_denegada_y_camara_retira_perfil_y_corte_y_avisa_de_ambos()
    {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_parser_stub(&dir);
        let binary = "/usr/bin/vasak-connect";
        con_decision(&service, 1000, binary, "camera", Decision::Allowed);
        let perfil = service.apparmor_dir.join(excepcion::nombre_de(binary));
        std::fs::write(&perfil, b"# perfil de prueba\n").unwrap();
        service
            .guardar_red(1000, binary.into(), false)
            .await
            .unwrap();
        assert!(firewall::enrolar::esta_cortado(&service.red, 1000, binary));
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .olvidar_programa(&servicio, 1000, binary)
            .await
            .expect("olvidar tiene que salir bien");

        assert!(!perfil.exists(), "el perfil tenía que retirarse");
        assert!(
            !firewall::enrolar::esta_cortado(&service.red, 1000, binary),
            "el corte de red tenía que retirarse"
        );
        let mut vistas = senales_en(flujo, &servicio).await;
        vistas.sort();
        assert_eq!(
            vistas,
            vec![(1000, "camera".to_string()), (1000, "network".to_string())]
        );
    }

    /// No regresión: olvidar con la red `Allowed` (sin corte) sale bien, no corta
    /// nada y avisa de `network` igual, para que el suscriptor refresque.
    #[tokio::test]
    async fn olvidar_un_programa_con_red_permitida_no_corta_y_avisa() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_parser_stub(&dir);
        let binary = "/home/x/f.AppImage";
        service
            .guardar_red(1000, binary.into(), true)
            .await
            .unwrap();
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .olvidar_programa(&servicio, 1000, binary)
            .await
            .expect("olvidar tiene que salir bien");

        assert!(!firewall::enrolar::esta_cortado(&service.red, 1000, binary));
        assert_eq!(
            senales_en(flujo, &servicio).await,
            vec![(1000, "network".to_string())]
        );
    }

    /// Olvidar un programa sin decisión de red no toca el conjunto del
    /// cortafuegos: un corte ajeno a la política (otro uid) queda intacto.
    #[tokio::test]
    async fn olvidar_un_programa_sin_decision_de_red_no_toca_el_cortafuegos() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_parser_stub(&dir);
        let binary = "/home/x/g.AppImage";
        con_decision(&service, 1000, binary, "camera", Decision::Allowed);
        firewall::enrolar::fijar(&service.red, 1000, binary, true);
        let (servicio, _oyente) = par_de_conexiones().await;

        service
            .olvidar_programa(&servicio, 1000, binary)
            .await
            .expect("olvidar tiene que salir bien");

        assert!(
            firewall::enrolar::esta_cortado(&service.red, 1000, binary),
            "sin decisión de red no hay corte que retirar"
        );
    }

    /// Volver a pedir un recurso cuya decisión guardada es un `Unknown` explícito
    /// no mueve el veredicto (`Unknown` -> `Unknown`): no avisa nada.
    #[tokio::test]
    async fn volver_a_pedir_un_recurso_en_unknown_explicito_no_emite() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/usr/bin/vasak-connect";
        con_decision(&service, 1000, binary, "camera", Decision::Unknown);
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .reask(&servicio, 1000, binary, "camera", Instant::now())
            .await
            .expect("el re-pedido tiene que pasar");

        assert!(senales_en(flujo, &servicio).await.is_empty());
    }

    /// #145: volver a pedir `network` con una denegación guardada avisa de `network`.
    /// Antes se suprimía porque este camino no reconciliaba el corte del cortafuegos;
    /// cerrado el gap, la señal es fiel. Sin el fix (con `&& resource_id != "network"`)
    /// no llegaba ninguna señal.
    #[tokio::test]
    async fn volver_a_pedir_network_denegada_emite_permission_changed() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/usr/bin/vasak-connect";
        service
            .guardar_red(1000, binary.into(), false)
            .await
            .unwrap();
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .reask(&servicio, 1000, binary, "network", Instant::now())
            .await
            .expect("el re-pedido tiene que pasar");

        assert_eq!(
            senales_en(flujo, &servicio).await,
            vec![(1000, "network".to_string())]
        );
    }

    /// #145, funcional: volver a pedir `network` con la red denegada y cortada deja
    /// la decisión en `Unknown` Y retira el corte. Sin el fix la política quedaba en
    /// `Unknown` pero el conjunto del cortafuegos seguía cortando la red.
    #[tokio::test]
    async fn volver_a_pedir_network_denegada_retira_el_corte() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/home/x/h.AppImage";
        service
            .guardar_red(1000, binary.into(), false)
            .await
            .unwrap();
        assert!(firewall::enrolar::esta_cortado(&service.red, 1000, binary));
        let (servicio, _oyente) = par_de_conexiones().await;

        service
            .reask(&servicio, 1000, binary, "network", Instant::now())
            .await
            .expect("el re-pedido tiene que pasar");

        let policy = service.store.load(1000).unwrap();
        assert_eq!(policy.decision(binary, "network"), Decision::Unknown);
        assert!(
            !firewall::enrolar::esta_cortado(&service.red, 1000, binary),
            "re-pedir la red tenía que retirar el corte"
        );
    }

    /// #145: el retiro del corte es sólo del programa y del usuario re-pedidos; el
    /// corte de otro programa del mismo usuario y el del mismo programa bajo otro
    /// usuario quedan intactos.
    #[tokio::test]
    async fn volver_a_pedir_network_solo_retira_el_corte_de_ese_programa_y_usuario() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/home/x/i.AppImage";
        let otro = "/home/x/j.AppImage";
        service
            .guardar_red(1000, binary.into(), false)
            .await
            .unwrap();
        firewall::enrolar::fijar(&service.red, 1000, otro, true);
        firewall::enrolar::fijar(&service.red, 1001, binary, true);
        let (servicio, _oyente) = par_de_conexiones().await;

        service
            .reask(&servicio, 1000, binary, "network", Instant::now())
            .await
            .expect("el re-pedido tiene que pasar");

        assert!(!firewall::enrolar::esta_cortado(&service.red, 1000, binary));
        assert!(firewall::enrolar::esta_cortado(&service.red, 1000, otro));
        assert!(firewall::enrolar::esta_cortado(&service.red, 1001, binary));
    }

    /// #145, no regresión: volver a pedir OTRO recurso (cámara, denegada o
    /// concedida) no toca el cortafuegos; el corte de red del mismo binario queda.
    /// Clava que `estaba_cortado` sólo vale para `network`.
    #[tokio::test]
    async fn volver_a_pedir_otro_recurso_no_retira_el_corte_de_red() {
        for previa in [Decision::Denied, Decision::Allowed] {
            let dir = tempfile::tempdir().unwrap();
            let service = servicio_con_almacen(&dir);
            let binary = "/usr/bin/vasak-connect";
            con_decision(&service, 1000, binary, "camera", previa);
            service
                .guardar_red(1000, binary.into(), false)
                .await
                .unwrap();
            let (servicio, _oyente) = par_de_conexiones().await;

            service
                .reask(&servicio, 1000, binary, "camera", Instant::now())
                .await
                .expect("el re-pedido tiene que pasar");

            let policy = service.store.load(1000).unwrap();
            assert_eq!(policy.decision(binary, "camera"), Decision::Unknown);
            assert!(
                firewall::enrolar::esta_cortado(&service.red, 1000, binary),
                "re-pedir la cámara ({previa:?}) no tiene que tocar el corte de red"
            );
            assert_eq!(policy.decision(binary, "network"), Decision::Denied);
        }
    }

    /// #145, no regresión: volver a pedir `network` que estaba `Allowed` (sin corte)
    /// sale bien, no corta nada y avisa para que el suscriptor refresque.
    #[tokio::test]
    async fn volver_a_pedir_network_permitida_no_corta_y_avisa() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/home/x/k.AppImage";
        service
            .guardar_red(1000, binary.into(), true)
            .await
            .unwrap();
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .reask(&servicio, 1000, binary, "network", Instant::now())
            .await
            .expect("el re-pedido tiene que pasar");

        let policy = service.store.load(1000).unwrap();
        assert_eq!(policy.decision(binary, "network"), Decision::Unknown);
        assert!(!firewall::enrolar::esta_cortado(&service.red, 1000, binary));
        assert_eq!(
            senales_en(flujo, &servicio).await,
            vec![(1000, "network".to_string())]
        );
    }

    /// #145, no regresión: volver a pedir `network` sin decisión guardada no avisa
    /// ni toca el cortafuegos (un corte ajeno a la política queda intacto).
    #[tokio::test]
    async fn volver_a_pedir_network_sin_decision_no_avisa_ni_toca_el_cortafuegos() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/home/x/l.AppImage";
        firewall::enrolar::fijar(&service.red, 1000, binary, true);
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .reask(&servicio, 1000, binary, "network", Instant::now())
            .await
            .expect("el re-pedido tiene que pasar");

        assert!(senales_en(flujo, &servicio).await.is_empty());
        assert!(
            firewall::enrolar::esta_cortado(&service.red, 1000, binary),
            "sin decisión de red no hay corte que retirar"
        );
    }

    /// #145: el barrido de pids vivos no se puede ejercer sin un enforcer BPF, así
    /// que se vigila en la fuente. `fijar(.., false)` cae tras el `save`, dentro del
    /// `write_lock` y condicionado a `estaba_cortado`; `resincronizar_red_viva`
    /// corre DESPUÉS de soltar el lock y también bajo `estaba_cortado`.
    #[test]
    fn reask_retira_el_corte_dentro_del_lock_y_resincroniza_fuera() {
        let cuerpo = cuerpo_de("async fn reask(");
        let lock = cuerpo.find("write_lock.lock()").expect("el lock");
        let guardado = cuerpo.find("self.store.save(").expect("el guardado");
        let fijar = cuerpo
            .find("enrolar::fijar(&self.red, uid, binary_path, false)")
            .expect("el retiro del corte");
        let resync = cuerpo
            .find("self.resincronizar_red_viva()")
            .expect("el barrido de pids vivos");
        let aviso = cuerpo.find("Self::avisar_cambio(").expect("el aviso");
        assert!(lock < guardado && guardado < fijar, "fijar va tras el save");
        assert!(fijar < resync, "el barrido va después de fijar");
        assert!(resync < aviso, "el aviso va tras reconciliar");
        // `fijar` queda bajo el lock: el bloque del lock cierra antes del barrido.
        let entre = &cuerpo[fijar..resync];
        assert!(
            entre.contains("\n        }\n"),
            "el write_lock se suelta entre `fijar` y el barrido"
        );
        assert!(
            cuerpo[fijar - 80..fijar].contains("estaba_cortado"),
            "el retiro sólo corre si había corte"
        );
        assert!(
            cuerpo[resync - 80..resync].contains("estaba_cortado"),
            "el barrido sólo corre si había corte"
        );
        assert!(
            cuerpo.contains(r#"resource_id == "network" && previa == Decision::Denied"#),
            "sólo `network` denegada deja un corte que retirar"
        );
        assert!(
            !cuerpo.contains(r#"resource_id != "network""#),
            "el aviso de `network` no se suprime"
        );
    }

    /// Bloqueante 2: volver a pedir un recurso concedido lo deja en `Unknown` y
    /// avisa de ese recurso con el uid del llamante.
    #[tokio::test]
    async fn volver_a_pedir_un_recurso_concedido_emite_permission_changed() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/usr/bin/vasak-connect";
        con_decision(&service, 1000, binary, "camera", Decision::Allowed);
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .reask(&servicio, 1000, binary, "camera", Instant::now())
            .await
            .expect("el re-pedido tiene que pasar");

        assert_eq!(
            senales_en(flujo, &servicio).await,
            vec![(1000, "camera".to_string())]
        );
    }

    /// Volver a pedir un recurso que ya estaba sin decidir no cambia nada: no avisa.
    #[tokio::test]
    async fn volver_a_pedir_un_recurso_sin_decision_no_emite() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .reask(
                &servicio,
                1000,
                "/usr/bin/vasak-connect",
                "camera",
                Instant::now(),
            )
            .await
            .expect("el re-pedido tiene que pasar");

        assert!(senales_en(flujo, &servicio).await.is_empty());
    }

    /// `SetDomainRule` persiste la regla y avisa con el recurso `network`: el
    /// bloqueo por dominio es un control de egreso de red.
    #[tokio::test]
    async fn guardar_una_regla_de_dominio_emite_permission_changed_de_network() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        service
            .guardar_dominio(
                &servicio,
                1000,
                "/usr/bin/vasak-mail".into(),
                "ads.com".into(),
                true,
            )
            .await
            .expect("la regla tiene que guardarse");

        assert_eq!(
            senales_en(flujo, &servicio).await,
            vec![(1000, "network".to_string())]
        );
    }

    /// Agente falso que contesta siempre `true` al diálogo.
    struct AgenteQueAcepta;

    #[zbus::interface(name = "ar.net.vasak.os.PermissionAgent")]
    impl AgenteQueAcepta {
        async fn request_permission(&self, _payload: &str) -> bool {
            true
        }
    }

    /// Corre `decide` con el recurso sin decidir y el diálogo contestado `true`,
    /// y devuelve las señales que vio el otro extremo.
    async fn senales_de_decide(recurso: &'static str) -> Vec<(u32, String)> {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let uid = unsafe { libc::getuid() };
        let subject = PinnedCaller::capture(std::process::id(), uid).unwrap();

        let (lado_servicio, lado_agente) = tokio::net::UnixStream::pair().unwrap();
        let guid = zbus::Guid::generate();
        let (servidor, conexion) = tokio::try_join!(
            zbus::connection::Builder::unix_stream(lado_agente)
                .server(guid)
                .unwrap()
                .p2p()
                .serve_at("/agente", AgenteQueAcepta)
                .unwrap()
                .build(),
            zbus::connection::Builder::unix_stream(lado_servicio)
                .p2p()
                .build(),
        )
        .unwrap();
        service
            .agents
            .lock()
            .await
            .register(
                uid,
                vasak_permissions_protocol::AGENT_BINARY,
                ":1.99".into(),
                "/agente".into(),
            )
            .unwrap();

        let flujo = zbus::MessageStream::from(&servidor);
        let permitido = service
            .decide(&conexion, &subject, recurso, String::new())
            .await
            .unwrap();
        assert!(permitido, "el diálogo contestó que sí");
        let vistas = senales_en(flujo, &conexion).await;
        drop(servidor);
        vistas
    }

    /// La respuesta de un diálogo (`Unknown` → permitido) es un cambio persistido
    /// y avisa del recurso con el uid del llamante.
    #[tokio::test]
    async fn contestar_un_dialogo_emite_permission_changed() {
        let uid = unsafe { libc::getuid() };
        assert_eq!(
            senales_de_decide("second-screen").await,
            vec![(uid, "second-screen".to_string())]
        );
    }

    /// Agente falso que, mientras el diálogo está abierto, deja anotado un bloqueo
    /// OBSERVADO (el audit vio al programa bloqueado) y contesta `false`: la
    /// persona elige Deny, lo mismo que el bloqueo.
    struct AgenteQueNiegaConBloqueoObservado {
        store: PolicyStore,
        uid: u32,
        aplicacion: Application,
        recurso: &'static str,
    }

    #[zbus::interface(name = "ar.net.vasak.os.PermissionAgent")]
    impl AgenteQueNiegaConBloqueoObservado {
        async fn request_permission(&self, _payload: &str) -> bool {
            let mut politica = self.store.load(self.uid).unwrap();
            politica.record_observed_block(&self.aplicacion, self.recurso);
            self.store.save(self.uid, &politica).unwrap();
            false
        }
    }

    /// Un Deny sobre un bloqueo observado de antes no mueve el veredicto efectivo
    /// (`Denied` → `Denied`): `decide` no tiene que avisar nada, y la decisión
    /// queda `Denied`. El caso `Unknown` → decidido lo cubre
    /// `contestar_un_dialogo_emite_permission_changed`.
    #[tokio::test]
    async fn negar_sobre_un_bloqueo_observado_no_emite_permission_changed() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let uid = unsafe { libc::getuid() };
        let subject = PinnedCaller::capture(std::process::id(), uid).unwrap();
        let agente = AgenteQueNiegaConBloqueoObservado {
            store: PolicyStore::at(dir.path().to_path_buf()),
            uid,
            aplicacion: subject.describe(),
            recurso: "camera",
        };

        let (lado_servicio, lado_agente) = tokio::net::UnixStream::pair().unwrap();
        let guid = zbus::Guid::generate();
        let (servidor, conexion) = tokio::try_join!(
            zbus::connection::Builder::unix_stream(lado_agente)
                .server(guid)
                .unwrap()
                .p2p()
                .serve_at("/agente", agente)
                .unwrap()
                .build(),
            zbus::connection::Builder::unix_stream(lado_servicio)
                .p2p()
                .build(),
        )
        .unwrap();
        service
            .agents
            .lock()
            .await
            .register(
                uid,
                vasak_permissions_protocol::AGENT_BINARY,
                ":1.99".into(),
                "/agente".into(),
            )
            .unwrap();

        let flujo = zbus::MessageStream::from(&servidor);
        let permitido = service
            .decide(&conexion, &subject, "camera", String::new())
            .await
            .unwrap();
        assert!(!permitido, "la persona contestó que no");
        let vistas = senales_en(flujo, &conexion).await;
        drop(servidor);

        let politica = service.store.load(uid).unwrap();
        assert_eq!(
            politica.decision(&subject.binary_path(), "camera"),
            Decision::Denied
        );
        assert!(
            vistas.is_empty(),
            "se emitió PermissionChanged sin que el veredicto cambiara: {vistas:?}"
        );
    }

    /// Una decisión ya guardada no cambia al consultar: `decide` no avisa.
    #[tokio::test]
    async fn consultar_un_recurso_ya_decidido_no_emite() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let uid = unsafe { libc::getuid() };
        let subject = PinnedCaller::capture(std::process::id(), uid).unwrap();
        con_decision(
            &service,
            uid,
            &subject.binary_path(),
            "second-screen",
            Decision::Allowed,
        );
        let (servicio, oyente) = par_de_conexiones().await;
        let flujo = zbus::MessageStream::from(&oyente);

        let permitido = service
            .decide(&servicio, &subject, "second-screen", String::new())
            .await
            .unwrap();

        assert!(permitido);
        assert!(senales_en(flujo, &servicio).await.is_empty());
    }

    /// `RecordPortalDecision` identifica al llamante por el bus (sólo el agente),
    /// así que no se puede correr sin un bus. Se vigila en la fuente que el aviso
    /// se emita DESPUÉS de persistir, con el uid del llamante y el recurso.
    #[test]
    fn la_decision_del_portal_avisa_tras_persistir_con_uid_y_recurso() {
        let completa = include_str!("main.rs");
        let fuente = completa.split("mod tests_reask").next().unwrap();
        let inicio = fuente
            .find("async fn record_portal_decision(")
            .expect("record_portal_decision");
        let cuerpo = &fuente[inicio..];
        let fin = cuerpo
            .find(
                "
    }
",
            )
            .expect("fin de record_portal_decision");
        // Sólo código: una línea de comentario que nombre la llamada no cuenta como aviso
        // (se descartan por su inicio, no por un `//` suelto, que puede ir en un string).
        let cuerpo: String = cuerpo[..fin]
            .lines()
            .filter(|linea| !linea.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let guardar = cuerpo.find(".save(caller.uid").expect("el guardado");
        let avisar = cuerpo
            .find("Self::avisar_cambio(connection, caller.uid, &resource_id,")
            .expect("el aviso lleva el uid del llamante y el recurso");
        assert!(guardar < avisar, "el aviso corre antes de persistir");
    }

    /// Recorta el cuerpo de un método del servicio (hasta su llave de cierre) con
    /// sólo el código: las líneas de comentario no cuentan.
    fn cuerpo_de(firma: &str) -> String {
        let completa = include_str!("main.rs");
        let fuente = completa.split("mod tests_reask").next().unwrap();
        let inicio = fuente.find(firma).unwrap_or_else(|| panic!("{firma}"));
        let cuerpo = &fuente[inicio..];
        let fin = cuerpo
            .find(
                "
    }
",
            )
            .unwrap_or_else(|| panic!("fin de {firma}"));
        cuerpo[..fin]
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// `guardar_red` (el cuerpo de la rama de red de `SetPermission`) devuelve si la
    /// decisión cambió: la primera vez sí (`Unknown` -> cortado), repetirla no, y
    /// fijar un valor distinto vuelve a ser cambio. Es lo que gobierna el aviso.
    #[tokio::test]
    async fn guardar_red_informa_cambio_solo_cuando_la_decision_se_mueve() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/home/x/c.AppImage";

        assert!(service
            .guardar_red(1000, binary.into(), false)
            .await
            .unwrap());
        assert!(
            !service
                .guardar_red(1000, binary.into(), false)
                .await
                .unwrap(),
            "repetir el mismo valor no es un cambio"
        );
        assert!(
            service
                .guardar_red(1000, binary.into(), true)
                .await
                .unwrap(),
            "un valor distinto es un cambio real"
        );
    }

    /// Gatear la señal no gatea el trabajo: aunque la decisión no cambie,
    /// `guardar_red` resincroniza el cortafuegos. Se desincroniza el conjunto a
    /// mano y se repite el mismo valor: la repetición lo tiene que reparar.
    #[tokio::test]
    async fn guardar_red_repetido_igual_resincroniza_el_cortafuegos() {
        let dir = tempfile::tempdir().unwrap();
        let service = servicio_con_almacen(&dir);
        let binary = "/home/x/d.AppImage";

        service
            .guardar_red(1000, binary.into(), false)
            .await
            .unwrap();
        assert!(firewall::enrolar::esta_cortado(&service.red, 1000, binary));

        // Desincroniza el conjunto vivo sin tocar la política guardada.
        firewall::enrolar::fijar(&service.red, 1000, binary, false);
        assert!(!firewall::enrolar::esta_cortado(&service.red, 1000, binary));

        let cambio = service
            .guardar_red(1000, binary.into(), false)
            .await
            .unwrap();
        assert!(!cambio, "la decisión guardada no cambió");
        assert!(
            firewall::enrolar::esta_cortado(&service.red, 1000, binary),
            "aunque no haya aviso, la resincronización corre igual"
        );
    }

    /// #142: el conjunto de red cortada se actualiza DENTRO del `write_lock`,
    /// después de persistir. La carrera sólo se ve con paralelismo real, así que se
    /// vigila en la fuente: `fijar` tiene que caer entre el `save` y el cierre de
    /// la sección crítica, antes del barrido de pids vivos. Sin el fix `fijar`
    /// vivía en `sincronizar_red`, fuera del lock.
    #[test]
    fn guardar_red_fija_el_corte_dentro_del_write_lock() {
        let cuerpo = cuerpo_de("async fn guardar_red(");
        let lock = cuerpo.find("write_lock.lock()").expect("el lock");
        let guardado = cuerpo.find("self.store.save(").expect("el guardado");
        let fijar = cuerpo
            .find("enrolar::fijar(")
            .expect("`fijar` tiene que estar en el cuerpo de guardar_red");
        let barrido = cuerpo
            .find("self.resincronizar_red_viva(")
            .expect("el barrido de pids vivos");
        assert!(
            lock < guardado && guardado < fijar,
            "`fijar` va tras el save"
        );
        assert!(
            fijar < barrido,
            "`fijar` va antes del barrido, fuera del lock"
        );
        // Entre `fijar` y el barrido se cierra el bloque del lock.
        assert!(
            cuerpo[fijar..barrido].contains("};"),
            "`fijar` tiene que quedar dentro del bloque del write_lock"
        );
    }

    /// #142, por comportamiento: mientras el `fijar` de una decisión no se haya
    /// aplicado al conjunto vivo, NINGUNA otra decisión puede persistirse, porque
    /// `fijar` corre dentro de la misma sección crítica que el `save`. La prueba
    /// retiene el candado de `red` (el que toma `fijar`) para dejar a la primera
    /// llamada clavada justo en `fijar`, lanza la opuesta y mira el disco: con
    /// `fijar` dentro del lock la segunda no llega a guardar; con `fijar` fuera
    /// del lock guarda enseguida y disco y conjunto quedan en órdenes opuestos.
    /// Al soltar, las dos convergen: lo que dice el disco es lo que dice `red`.
    // Retener el candado de `red` a través de los `.await` es intencional: es el
    // mecanismo de la prueba (clava a `fijar`), no un descuido. En un runtime
    // multi_thread no hay deadlock porque las tareas corren en otros hilos.
    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn guardar_red_concurrentes_dejan_disco_y_conjunto_de_acuerdo() {
        let dir = tempfile::tempdir().unwrap();
        let service = Arc::new(servicio_con_almacen(&dir));
        let binary = "/home/x/a.AppImage";
        let en_disco = |service: &PermissionService| {
            service
                .store
                .load(1000)
                .unwrap()
                .decision(binary, "network")
        };
        // Espera (acotada) a que el disco diga `esperada`; devuelve si lo dijo.
        async fn disco_dice(
            service: &PermissionService,
            binary: &str,
            esperada: Decision,
            hasta: std::time::Duration,
        ) -> bool {
            let limite = std::time::Instant::now() + hasta;
            while std::time::Instant::now() < limite {
                let ahora = service
                    .store
                    .load(1000)
                    .unwrap()
                    .decision(binary, "network");
                if ahora == esperada {
                    return true;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            false
        }

        // `fijar` queda bloqueada en el candado del conjunto que retiene la prueba.
        let retenido = service.red.lock().unwrap();

        // A: descortar. Guarda `Allowed` y queda clavada en `fijar`.
        let a = {
            let service = Arc::clone(&service);
            tokio::spawn(async move { service.guardar_red(1000, binary.into(), true).await })
        };
        assert!(
            disco_dice(
                &service,
                binary,
                Decision::Allowed,
                std::time::Duration::from_secs(30)
            )
            .await,
            "la primera decisión tenía que llegar al disco"
        );

        // B: cortar. Su `save` tiene que esperar al lock de A, que sigue dentro.
        let b = {
            let service = Arc::clone(&service);
            tokio::spawn(async move { service.guardar_red(1000, binary.into(), false).await })
        };
        let se_colo = disco_dice(
            &service,
            binary,
            Decision::Denied,
            std::time::Duration::from_millis(1500),
        )
        .await;
        assert!(
            !se_colo,
            "la decisión opuesta se persistió mientras el `fijar` de la anterior seguía pendiente: \
             disco y conjunto pueden terminar en desacuerdo"
        );

        drop(retenido);
        a.await.unwrap().unwrap();
        b.await.unwrap().unwrap();

        let cortado = firewall::enrolar::esta_cortado(&service.red, 1000, binary);
        assert_eq!(
            en_disco(&service) == Decision::Denied,
            cortado,
            "la decisión persistida y el conjunto vivo tienen que coincidir"
        );
        // B corrió después de A: la última decisión es cortar.
        assert_eq!(en_disco(&service), Decision::Denied);
        assert!(cortado);
    }

    /// #142: `sincronizar_red` ya no existe y el barrido de pids vivos no vuelve
    /// a fijar el conjunto por su cuenta (fuera del lock).
    #[test]
    fn el_barrido_de_red_viva_no_fija_el_corte() {
        let completa = include_str!("main.rs");
        let fuente = completa.split("mod tests_reask").next().unwrap();
        assert!(!fuente.contains("fn sincronizar_red"));
        assert!(!fuente.contains(".sincronizar_red("));
        let barrido = cuerpo_de("async fn resincronizar_red_viva(");
        assert!(!barrido.contains("enrolar::fijar("));
    }

    /// `SetPermission` no tiene bus en las pruebas, así que se vigila en la fuente
    /// que cada `avisar_cambio` quede bajo `if cambió` y que la reconciliación de
    /// AppArmor y el sync de red NO queden bajo ese gate: sólo la señal se gatea.
    #[test]
    fn set_permission_avisa_solo_si_cambio_y_reconcilia_siempre() {
        let cuerpo = cuerpo_de("async fn set_permission(");
        assert_eq!(cuerpo.matches("Self::avisar_cambio(").count(), 1);
        let gate = cuerpo
            .find("if cambió {")
            .expect("el aviso tiene que ir bajo `if cambió`");
        let aviso = cuerpo.find("Self::avisar_cambio(").unwrap();
        assert!(gate < aviso, "avisar_cambio corre fuera del gate `cambió`");
        // El gate es lo último antes de devolver: nada de trabajo cae dentro.
        let tras_gate = &cuerpo[gate..];
        assert!(!tras_gate.contains("reconciliar_excepcion"));
        assert!(!tras_gate.contains("guardar_red"));
        // Y la reconciliación sigue incondicional: vive antes, en la rama.
        assert!(cuerpo[..gate].contains("self.reconciliar_excepcion("));
        assert!(cuerpo[..gate].contains("self.guardar_red("));
        // La política se registra y el veredicto sale de `record`/`guardar_red`.
        assert!(cuerpo.contains("let cambió = policy.record("));
    }

    /// `RecordPortalDecision` emite sólo si `record` dijo que el veredicto cambió, y
    /// guarda siempre.
    #[test]
    fn la_decision_del_portal_avisa_solo_si_cambio_y_guarda_siempre() {
        let cuerpo = cuerpo_de("async fn record_portal_decision(");
        let gate = cuerpo
            .find("if cambió {")
            .expect("el aviso tiene que ir bajo `if cambió`");
        let aviso = cuerpo.find("Self::avisar_cambio(").expect("aviso");
        let guardar = cuerpo.find(".save(caller.uid").expect("guardado");
        assert_eq!(cuerpo.matches("Self::avisar_cambio(").count(), 1);
        assert!(
            guardar < gate,
            "guardar tiene que correr siempre, antes del gate"
        );
        assert!(gate < aviso, "avisar_cambio corre fuera del gate `cambió`");
        assert!(cuerpo.contains("let cambió = policy.record("));
    }

    /// #158: el barrido periódico de 30 s corre un `resincronizar` completo cuando,
    /// DESPUÉS del reintento acotado de pendientes M0, siguen quedando cortes
    /// fallidos (los que ese reintento difiere por ambiguos). Va gateado por
    /// `hay_cortes_fallidos` —no barre `/proc` en el caso normal— y fuera del candado
    /// del enforcer (`resincronizar` toma los suyos). El bucle vive en `main`, que no
    /// se puede arrancar en una prueba, así que se vigila en la fuente.
    #[test]
    fn el_barrido_periodico_resincroniza_si_quedan_cortes_fallidos_tras_el_reintento() {
        let completa = include_str!("main.rs");
        let fuente = completa.split("mod tests_reask").next().unwrap();
        let inicio = fuente
            .find("let contexto_barrido = contexto.clone();")
            .expect("el barrido periódico de 30 s");
        let barrido: String = fuente[inicio..]
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");

        let reintento = barrido
            .find("reintentar_pendientes_m0()")
            .expect("el reintento acotado sigue corriendo");
        let consulta = barrido
            .find("hay_cortes_fallidos()")
            .expect("el barrido consulta si quedan cortes fallidos");
        let gate = barrido
            .find("if hay_cortes_fallidos {")
            .expect("el resync va gateado por el predicado");
        let resync = barrido[gate..]
            .find("firewall::enrolar::resincronizar(&ctx)")
            .map(|i| i + gate)
            .expect("el tick llama a resincronizar con el contexto del barrido");

        assert!(
            reintento < consulta,
            "el predicado se lee DESPUÉS del reintento acotado"
        );
        assert!(
            consulta < gate && gate < resync,
            "resincronizar bajo el gate"
        );
        // El cuerpo del `if`, por llaves balanceadas: el resync tiene que estar
        // ADENTRO (no tras un `{}` vacío) y sin ningún candado del enforcer vivo.
        let abre = gate + "if hay_cortes_fallidos ".len();
        let mut nivel = 0usize;
        let mut cierra = None;
        for (i, c) in barrido[abre..].char_indices() {
            match c {
                '{' => nivel += 1,
                '}' => {
                    nivel -= 1;
                    if nivel == 0 {
                        cierra = Some(abre + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let cuerpo = &barrido[abre + 1..cierra.expect("el `if` cierra su bloque")];
        assert!(
            cuerpo.contains("firewall::enrolar::resincronizar(&ctx)"),
            "resincronizar corre DENTRO del bloque del gate: {cuerpo:?}"
        );
        assert!(
            !cuerpo.contains(".lock()"),
            "resincronizar corre fuera del candado del enforcer"
        );
        // Ningún guard del enforcer sostenido hasta ahí: el candado se toma una vez,
        // dentro de la expresión que calcula el predicado (el guard es temporal del
        // cierre) y no se liga a una variable `guard` que siga viva en el resync.
        let antes_del_gate = &barrido[consulta..gate];
        // Y el último `.lock()` previo al gate tiene que haber cerrado todos sus
        // bloques antes de él: un `if let Ok(guard) = ...lock() { ... if gate {` deja
        // llaves abiertas y sostendría el guard a través del resync (deadlock).
        let ultimo_lock = barrido[..gate]
            .rfind(".lock()")
            .expect("el candado del predicado");
        // Todo `.lock()` previo al gate se CONSUME inline, como temporario: tiene que
        // seguir `.ok()` y enseguida `.and_then(` o `.map(`, de modo que el guard sólo
        // existe como parámetro del cierre. Cualquier otra forma lo deja ligado a un
        // binding (`let _g = ...lock().ok();`, `let guard = ...lock()...;`) o a un
        // `if let`/`match`, y lo sostendría a través del resync (deadlock).
        for (i, _) in barrido[..gate].match_indices(".lock()") {
            let sigue: String = barrido[i + ".lock()".len()..]
                .chars()
                .filter(|c| !c.is_whitespace())
                .take(15)
                .collect();
            assert!(
                sigue.starts_with(".ok().and_then(") || sigue.starts_with(".ok().map("),
                "el guard del enforcer debe consumirse inline, sin ligarse a nada: {sigue:?}"
            );
        }
        let abiertas = barrido[ultimo_lock..gate].matches('{').count();
        let cerradas = barrido[ultimo_lock..gate].matches('}').count();
        assert_eq!(
            abiertas, cerradas,
            "el candado del enforcer sigue vivo al llegar al resync"
        );
        assert!(
            !antes_del_gate.contains("let mut guard") && !antes_del_gate.contains("let guard"),
            "el guard del enforcer no puede ligarse a una variable viva hasta el resync"
        );
    }
}
