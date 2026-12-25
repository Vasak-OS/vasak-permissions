//! Perfiles de excepción: permitirle a **una** aplicación lo que el perfil
//! general le niega a todas.
//!
//! # Por qué hace falta un perfil aparte
//!
//! El perfil general se engancha a `@{HOME}/**/*.AppImage`, o sea a todos los
//! AppImage a la vez. No hay forma de exceptuar uno tocando ese archivo:
//! cualquier permiso que se agregue ahí se lo lleva el conjunto entero.
//!
//! La salida es un segundo perfil enganchado a la **ruta exacta** de esa
//! aplicación y sin las negaciones. AppArmor elige la coincidencia más
//! específica, así que ésa queda libre y el resto sigue bloqueado.
//!
//! Comprobado a mano antes de escribir esto, con dos aplicaciones de prueba: la
//! que tiene excepción abre la cámara y la otra sigue sin poder.
//!
//! # Lo que este módulo cuida
//!
//! La parte riesgosa no es generar el texto sino **representar la ruta**. La
//! cadena de enganche de AppArmor admite comodines: una ruta que contenga `*`,
//! `?`, `[` o `{` no se interpreta literalmente, y una excepción pensada para
//! una aplicación podría terminar cubriendo otras. Que es justo lo contrario de
//! lo que se pide.
//!
//! Por eso las rutas que no se pueden representar sin ambigüedad **se
//! rechazan** en lugar de intentar escaparlas. Una aplicación en una ruta así
//! se queda sin excepción, y eso es mucho mejor que una excepción que cubra de
//! más sin que nadie se entere.

use vasak_permissions_protocol::Resource;

/// Por qué una ruta no puede tener excepción.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Motivo {
    /// Sin ruta absoluta no hay enganche posible.
    NoEsAbsoluta,
    /// Lleva un carácter que AppArmor leería como comodín, o que rompería la
    /// sintaxis del archivo.
    CaracterAmbiguo(char),
}

impl std::fmt::Display for Motivo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Motivo::NoEsAbsoluta => write!(f, "la ruta no es absoluta"),
            Motivo::CaracterAmbiguo(c) => write!(
                f,
                "la ruta lleva '{c}', que AppArmor podría interpretar como comodín"
            ),
        }
    }
}

/// Los caracteres que no se aceptan en la ruta de una excepción.
///
/// Los cuatro primeros son comodines de AppArmor; los demás romperían la
/// sintaxis del archivo o el entrecomillado.
const AMBIGUOS: &[char] = &['*', '?', '[', ']', '{', '}', '"', '\\', '\n', '\r'];

/// El nombre del perfil para esa ruta.
///
/// Tiene que ser único entre todos los perfiles cargados, así que se deriva de
/// la ruta entera y no del nombre del archivo: dos aplicaciones distintas
/// pueden llamarse igual en carpetas distintas.
///
/// La codificación es reversible —cada `_` de la ruta original se duplica—, así
/// que dos rutas distintas nunca dan el mismo nombre. Sin eso, `/a/b` y `/a_b`
/// colisionarían y una excepción pisaría a la otra.
/// Con qué empieza el nombre de todo perfil de excepción.
///
/// Es también lo que el vigilante del registro usa para reconocerlos, así que
/// vive acá y no escrito dos veces: separarlos dejaría los bloqueos de una
/// aplicación con excepción sin aviso ninguno.
pub const PREFIJO: &str = "vasak-permitida";

pub fn nombre_de(ruta: &str) -> String {
    let mut nombre = String::from(PREFIJO);
    for c in ruta.chars() {
        match c {
            '_' => nombre.push_str("__"),
            '/' => nombre.push('_'),
            c if c.is_ascii_alphanumeric() || c == '-' || c == '.' => nombre.push(c),
            _ => {
                // Cualquier otra cosa —espacios, acentos— va como su código,
                // entre guiones, para no perder la unicidad.
                nombre.push_str(&format!("-{}-", c as u32));
            }
        }
    }
    nombre
}

/// Lo que el perfil general niega, y cómo se escribe cada negación.
///
/// Tiene que ser lo mismo que hay en `/etc/apparmor.d/vasak-appimage`: si allá
/// se agrega una negación y acá no, una excepción parcial la levantaría sin
/// querer.
pub(crate) const NEGACIONES: &[(Resource, &[&str])] = &[
    (Resource::Camera, &["audit deny /dev/video* rwk,"]),
    (Resource::Microphone, &["audit deny /dev/snd/pcmC*D*c rwk,"]),
    // Las credenciales son varias reglas y una sola decisión. Están juntas
    // porque preguntarlas por separado sería pedirle a la persona que
    // distinga entre confiarle a un programa su clave de SSH y confiarle la
    // de GPG, que es una distinción que nadie hace.
    //
    // `rwkl` y no `rwk`: sin la `l` se puede crear un enlace duro al archivo
    // desde fuera del directorio negado y leerlo por ahí, que deja la valla
    // en decorado.
    (
        Resource::Credentials,
        &[
            "audit deny @{HOME}/.ssh/** rwkl,",
            "audit deny @{HOME}/.gnupg/** rwkl,",
            // El llavero del escritorio: su base guarda todas las contraseñas
            // de la sesión.
            "audit deny @{HOME}/.local/share/vasak-keyring/** rwkl,",
            // Y el socket del llavero, por donde llega la contraseña al iniciar
            // sesión. El perfil general lo tiene en este mismo grupo, así que
            // con Credentials concedido se levanta como los demás; sin conceder,
            // queda negado igual que la base del llavero.
            "audit deny /run/user/*/vasak-keyring/** rw,",
            // El agente de SSH es peor que la clave: con el socket no hace
            // falta leer ningún archivo para firmar con ella.
            "audit deny /run/user/*/ssh-agent.socket rw,",
            "audit deny /run/user/*/gnupg/** rw,",
            // Los que valen una sesión entera sin ser una clave.
            "audit deny @{HOME}/.netrc rwkl,",
            "audit deny @{HOME}/.git-credentials rwkl,",
            "audit deny @{HOME}/.npmrc rwkl,",
            "audit deny @{HOME}/.aws/** rwkl,",
            "audit deny @{HOME}/.kube/** rwkl,",
            "audit deny @{HOME}/.config/gh/** rwkl,",
            "audit deny @{HOME}/.docker/config.json rwkl,",
        ],
    ),
];

/// El texto del perfil de excepción para esa ruta.
///
/// `permitidos` son los recursos que esta aplicación **sí** puede usar. Los que
/// no estén en esa lista se siguen negando acá.
///
/// Esa distinción es el punto: una excepción sin negaciones devolvería de una
/// vez todo lo que el perfil general quita, así que permitir la cámara
/// permitiría también el micrófono. Un permiso que concede de más es peor que
/// no tenerlo, porque quien lo dio cree que dio otra cosa.
pub fn perfil_para(ruta: &str, permitidos: &[Resource]) -> Result<String, Motivo> {
    if !ruta.starts_with('/') {
        return Err(Motivo::NoEsAbsoluta);
    }
    if let Some(c) = ruta.chars().find(|c| AMBIGUOS.contains(c)) {
        return Err(Motivo::CaracterAmbiguo(c));
    }

    let negaciones: String = NEGACIONES
        .iter()
        .filter(|(recurso, _)| !permitidos.contains(recurso))
        .flat_map(|(_, reglas)| reglas.iter())
        .map(|regla| format!("\n  {regla}\n"))
        .collect();

    Ok(format!(
        r#"# ARCHIVO GENERADO — no editar a mano.
#
# Excepción para una aplicación: le devuelve el acceso que el perfil general
# /etc/apparmor.d/vasak-appimage le niega a todas.
#
# Existe porque ese perfil se engancha a todos los AppImage a la vez y no se
# puede exceptuar uno desde ahí. AppArmor elige la coincidencia más específica,
# así que este perfil —enganchado a una ruta exacta— le gana al general.
#
# Se borra para volver a bloquear la aplicación.

abi <abi/4.0>,

include <tunables/global>

profile {nombre} "{ruta}" {{
  # Todo permitido, y después se vuelve a negar lo que esta aplicación no tiene
  # concedido. Sin las negaciones de abajo, la excepción devolvería de una vez
  # todo lo que el perfil general quita.
  file,
  network,
  unix,
  signal,
  ptrace,
  dbus,
  capability,
  mount,
  umount,
  pivot_root,
  io_uring,
  mqueue,
  userns,
  # El salto de perfil, negado del todo —va siempre, no depende de lo concedido—.
  # Sin esto un AppImage confinado podría `aa_change_profile("unconfined")` y
  # anular todas las negaciones de abajo. Mismo criterio que el perfil general.
  audit deny change_profile,
  # Lo mismo por la otra puerta: apparmorfs. Con `capability,` y `file,` amplios,
  # en teoría un AppImage podría escribir `/sys/kernel/security/apparmor/.replace`
  # y cambiarse el perfil. El kernel ya lo rechaza (confinado no administra
  # política), pero se niega la escritura igual. Sólo `w`: leer es legítimo.
  audit deny /sys/kernel/security/apparmor/** w,
  # Los sockets privilegiados de medios, negados siempre. El perfil general los
  # niega sin condición y NO son un recurso que se conceda —ni con Camera: el
  # acceso legítimo a la cámara va por el `pipewire-0` normal que media
  # WirePlumber, no por estos—, así que van acá, en la base, no en `NEGACIONES`.
  # `-priv` es la entrada del portal; `-manager` ve todo el grafo, incluidos los
  # streams de otras apps (decisión 4). Sin esto cualquier excepción los reabría.
  audit deny /run/user/*/pipewire-0-priv rw,
  audit deny /run/user/*/pipewire-0-manager rw,
{negaciones}
  include if exists <local/{nombre}>
}}
"#,
        nombre = nombre_de(ruta),
        ruta = ruta,
        negaciones = negaciones,
    ))
}

// ── Ponerlas y sacarlas ─────────────────────────────────────────────────────

/// Dónde viven los perfiles de excepción.
///
/// El mismo directorio que los demás, y con el prefijo `vasak-`, para que el
/// cargador del sistema —que toma `/etc/apparmor.d/vasak-*`— los cargue solos
/// en cada arranque. Una excepción tiene que sobrevivir al reinicio: es una
/// decisión que la persona tomó, no un estado de la sesión.
///
/// Es `pub(crate)` para que el servicio arme su `apparmor_dir` desde esta misma
/// fuente en producción, en vez de repetir la ruta escrita a mano.
pub(crate) const DIRECTORIO: &str = "/etc/apparmor.d";

/// Aplica lo decidido para una aplicación, escribiendo en `directorio`
/// (`/etc/apparmor.d` en producción; un directorio de prueba cuando se ejercita
/// la reconciliación sin root).
///
/// `permitidos` es la lista completa de lo que esa aplicación tiene concedido,
/// no un agregado: se pasa entera cada vez y el perfil se reescribe. Así el
/// archivo en disco siempre refleja la decisión guardada, en lugar de ser el
/// resultado de una sucesión de cambios que puede haberse desincronizado.
///
/// Sin nada permitido no queda un perfil que no permite nada: se **borra**. El
/// perfil general vuelve a ser el que engancha, que es exactamente el estado
/// original.
pub(crate) fn aplicar_en(
    directorio: &std::path::Path,
    programa: &std::path::Path,
    binary_path: &str,
    permitidos: &[Resource],
) -> Result<(), String> {
    let archivo = directorio.join(nombre_de(binary_path));

    if permitidos.is_empty() {
        if !archivo.exists() {
            return Ok(());
        }
        // Se descarga antes de borrar: al revés, el perfil quedaría cargado en
        // el kernel sin archivo que lo respalde, y seguiría permitiendo hasta
        // el próximo reinicio sin que nada lo delate.
        descargar(programa, &archivo)?;
        return std::fs::remove_file(&archivo)
            .map_err(|e| format!("no se pudo borrar {}: {e}", archivo.display()));
    }

    let contenido = perfil_para(binary_path, permitidos).map_err(|motivo| motivo.to_string())?;

    // Qué había antes de reescribir, para poder volver atrás si el parser rechaza
    // el perfil nuevo. Sin esto, un `cargar` fallido dejaría en disco el contenido
    // nuevo —que concede—, y el cargador del sistema lo tomaría en el próximo
    // arranque pese al error: el perfil no se cargó ahora, pero `/etc/apparmor.d`
    // es la fuente del arranque.
    let previo = match std::fs::read(&archivo) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("no se pudo leer {}: {e}", archivo.display())),
    };

    // `write` puede truncar el archivo antes de fallar (ENOSPC, error de E/S):
    // si se propaga el error sin más, en disco queda un perfil a medias que el
    // cargador del sistema tomaría en el próximo arranque. Se restaura `previo`
    // antes de devolver el error.
    if let Err(e) = std::fs::write(&archivo, contenido) {
        restaurar_archivo(&archivo, previo.as_deref());
        return Err(format!("no se pudo escribir {}: {e}", archivo.display()));
    }

    if let Err(error) = cargar(programa, &archivo) {
        // El parser rechazó el perfil: el kernel sigue con el de antes, así que
        // se devuelve el archivo a como estaba —su contenido previo, o borrado si
        // no existía— para que disco y kernel no queden diciendo cosas distintas.
        restaurar_archivo(&archivo, previo.as_deref());
        return Err(error);
    }
    Ok(())
}

/// Devuelve el archivo del perfil a un contenido previo capturado, o lo borra si
/// no existía. Sólo toca el archivo: se usa cuando el parser rechazó el perfil
/// nuevo, en cuyo caso el kernel nunca cargó nada y no hay que recargarlo.
///
/// Un fallo al restaurar sólo se registra: ya se va a devolver el error original
/// del parser y no queda nada mejor por hacer acá.
fn restaurar_archivo(archivo: &std::path::Path, previo: Option<&[u8]>) {
    let resultado = match previo {
        Some(bytes) => std::fs::write(archivo, bytes),
        None => match std::fs::remove_file(archivo) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            otro => otro,
        },
    };
    if let Err(e) = resultado {
        tracing::error!(
            "no se pudo restaurar {} tras un perfil rechazado; quedó escrito un \
             perfil que el cargador tomaría al arrancar: {e}",
            archivo.display()
        );
    }
}

/// Lee el texto del perfil de excepción en disco para una ruta, si existe.
///
/// Se usa para capturar el estado anterior antes de reescribirlo y poder volver
/// exactamente a él si un paso posterior falla. El perfil es machine-wide y keyed
/// por ruta **sin uid**: puede contener grants de otros usuarios para la misma
/// ruta que una lista derivada de la política de un solo usuario no conoce, así
/// que recomponerlo desde esa lista los perdería. Volver al texto tal cual estaba
/// no.
pub(crate) fn leer_perfil_en(
    directorio: &std::path::Path,
    binary_path: &str,
) -> std::io::Result<Option<Vec<u8>>> {
    let archivo = directorio.join(nombre_de(binary_path));
    match std::fs::read(&archivo) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Restaura el perfil de una ruta a un contenido previo capturado con
/// [`leer_perfil`], **recargándolo** en el kernel. `None` significa que no había
/// archivo: se descarga y se borra, y el perfil general vuelve a enganchar.
///
/// A diferencia de reconstruir el perfil desde una lista de recursos, esto no
/// pierde los grants de otros usuarios para la misma ruta: reescribe el texto tal
/// cual estaba. Se usa para deshacer un `aplicar` que ya tuvo éxito cuando un
/// paso posterior falla, por eso recarga —el kernel ya tiene el perfil nuevo—.
pub(crate) fn restaurar_perfil_en(
    directorio: &std::path::Path,
    programa: &std::path::Path,
    binary_path: &str,
    previo: Option<&[u8]>,
) -> Result<(), String> {
    let archivo = directorio.join(nombre_de(binary_path));
    match previo {
        Some(bytes) => {
            std::fs::write(&archivo, bytes)
                .map_err(|e| format!("no se pudo restaurar {}: {e}", archivo.display()))?;
            cargar(programa, &archivo)
        }
        None => {
            if !archivo.exists() {
                return Ok(());
            }
            descargar(programa, &archivo)?;
            std::fs::remove_file(&archivo)
                .map_err(|e| format!("no se pudo borrar {}: {e}", archivo.display()))
        }
    }
}

/// Si una decisión sobre este recurso mueve el conjunto que el perfil de AppArmor
/// representa.
///
/// Sólo los recursos de [`NEGACIONES`] —cámara, micrófono, credenciales— viven en
/// el perfil; un recurso de consentimiento —second-screen, files, web, store…— no
/// aparece ahí, así que cambiar su decisión no tiene nada que reconciliar y
/// alcanza con guardarla.
///
/// Es una pregunta distinta de [`Resource::is_enforceable`], que mira si un
/// rechazo se puede confiar (ahí sólo cuentan la red y las cuentas): la cámara no
/// es `is_enforceable` todavía —un programa puede pedirle a PipeWire— pero sí vive
/// en el perfil, así que acá cuenta.
pub fn afecta_el_perfil(resource_id: &str) -> bool {
    match Resource::from_id(resource_id) {
        Some(recurso) => NEGACIONES.iter().any(|(r, _)| *r == recurso),
        None => false,
    }
}

fn cargar(programa: &std::path::Path, archivo: &std::path::Path) -> Result<(), String> {
    correr_parser(programa, &["--replace"], archivo)
}

fn descargar(programa: &std::path::Path, archivo: &std::path::Path) -> Result<(), String> {
    correr_parser(programa, &["--remove"], archivo)
}

/// Corre el binario `apparmor_parser` (`programa`). Es un parámetro, no la
/// constante `"apparmor_parser"`, para que las pruebas puedan inyectar un
/// stub determinista (`/bin/true`, `/bin/false`) y no dependan de que el
/// parser del sistema exista ni de cómo se porte según el entorno.
fn correr_parser(
    programa: &std::path::Path,
    argumentos: &[&str],
    archivo: &std::path::Path,
) -> Result<(), String> {
    let salida = std::process::Command::new(programa)
        .args(argumentos)
        .arg(archivo)
        .output()
        .map_err(|e| format!("no se pudo ejecutar apparmor_parser: {e}"))?;
    if salida.status.success() {
        return Ok(());
    }
    Err(format!(
        "apparmor_parser falló: {}",
        String::from_utf8_lossy(&salida.stderr).trim()
    ))
}

/// Los recursos de hardware que una aplicación tiene concedidos.
///
/// Sólo los que el perfil general niega: el resto no se representa en AppArmor,
/// así que ponerlo en la excepción no cambiaría nada y confundiría a quien lea
/// el archivo.
pub fn permitidos_de(policy: &crate::policy::UserPolicy, binary_path: &str) -> Vec<Resource> {
    NEGACIONES
        .iter()
        .map(|(recurso, _)| recurso)
        .filter(|recurso| policy.decision(binary_path, &recurso.as_id()).is_allowed())
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    use vasak_permissions_protocol::{Application, Decision, Provenance};

    fn una_app(ruta: &str) -> Application {
        Application {
            binary_path: ruta.to_string(),
            display_name: "prueba".into(),
            provenance: Provenance::Unverified,
        }
    }

    /// Lo concedido sale de la política guardada, no de lo que se acaba de
    /// tocar: si no, cambiar el micrófono reescribiría el perfil olvidando que
    /// la cámara ya estaba permitida.
    /// Permitir las credenciales las levanta **todas**: es una sola decisión.
    #[test]
    fn permitir_credenciales_levanta_todas_sus_negaciones() {
        let con = perfil_para("/home/x/a.AppImage", &[Resource::Credentials]).unwrap();
        assert!(!con.contains(".ssh"), "quedó negado ~/.ssh");
        assert!(!con.contains(".gnupg"));
        assert!(!con.contains("ssh-agent"));
        assert!(!con.contains("vasak-keyring"));
        // Y no toca lo otro: quien permitió las claves no permitió la cámara.
        assert!(con.contains("deny /dev/video*"));
    }

    /// Y no permitirlas las mantiene todas, sin que se escape ninguna.
    #[test]
    fn sin_permiso_se_niegan_todas_las_credenciales() {
        let sin = perfil_para("/home/x/a.AppImage", &[Resource::Camera]).unwrap();
        let reglas = NEGACIONES
            .iter()
            .find(|(r, _)| *r == Resource::Credentials)
            .unwrap()
            .1;
        for regla in reglas {
            assert!(sin.contains(regla), "falta en el perfil: {regla}");
        }
    }

    /// El agente de SSH se niega junto con la clave.
    ///
    /// Negar `~/.ssh` y dejar el socket del agente sería seguridad de mentira:
    /// con el socket no hace falta leer ningún archivo para firmar con la
    /// clave. Van juntos o no sirve ninguno.
    #[test]
    fn el_agente_va_con_la_clave() {
        let reglas = NEGACIONES
            .iter()
            .find(|(r, _)| *r == Resource::Credentials)
            .unwrap()
            .1;
        assert!(reglas.iter().any(|r| r.contains(".ssh/")));
        assert!(reglas.iter().any(|r| r.contains("ssh-agent.socket")));
    }

    /// Los enlaces duros cuentan.
    ///
    /// Sin la `l`, se puede crear un enlace al archivo desde afuera del
    /// directorio negado y leerlo por ahí — la valla queda de decorado. Los
    /// sockets van sin `l` porque no se enlazan.
    #[test]
    fn las_negaciones_de_archivo_cubren_el_enlace_duro() {
        let reglas = NEGACIONES
            .iter()
            .find(|(r, _)| *r == Resource::Credentials)
            .unwrap()
            .1;
        for regla in reglas.iter().filter(|r| r.contains("@{HOME}")) {
            assert!(regla.contains("rwkl,"), "sin enlace duro: {regla}");
        }
    }

    #[test]
    fn lo_permitido_se_lee_de_la_politica_entera() {
        let mut politica = crate::policy::UserPolicy::default();
        let app = una_app("/home/x/a.AppImage");
        politica.record(&app, "camera", Decision::Allowed, false);
        politica.record(&app, "microphone", Decision::Denied, false);

        let permitidos = permitidos_de(&politica, "/home/x/a.AppImage");
        assert_eq!(permitidos, vec![Resource::Camera]);
    }

    #[test]
    fn una_aplicacion_sin_nada_decidido_no_tiene_permitido_nada() {
        let politica = crate::policy::UserPolicy::default();
        assert!(permitidos_de(&politica, "/home/x/a.AppImage").is_empty());
    }

    /// Los recursos que AppArmor no representa no entran en la excepción, aunque
    /// estén concedidos: ponerlos ahí no cambiaría nada y confundiría a quien
    /// lea el archivo.
    #[test]
    fn los_recursos_que_apparmor_no_niega_no_entran() {
        let mut politica = crate::policy::UserPolicy::default();
        let app = una_app("/home/x/a.AppImage");
        politica.record(&app, "screen-capture", Decision::Allowed, false);
        politica.record(&app, "account.email", Decision::Allowed, false);

        assert!(permitidos_de(&politica, "/home/x/a.AppImage").is_empty());
    }

    #[test]
    fn el_perfil_engancha_la_ruta_exacta_y_no_niega_nada() {
        let perfil = perfil_para(
            "/home/alguien/Apps/cosa.AppImage",
            &[Resource::Camera, Resource::Microphone],
        )
        .unwrap();
        assert!(perfil.contains(r#""/home/alguien/Apps/cosa.AppImage""#));
        assert!(perfil.contains("file,"));
    }

    /// Sin esta negación un AppImage confinado podría saltar a `unconfined` con
    /// `aa_change_profile` y anular todas las negaciones por recurso. Se mira la
    /// regla, no la palabra: el comentario del perfil también la nombra.
    #[test]
    fn el_perfil_de_excepcion_no_deja_saltar_a_otro_perfil() {
        for permitidos in [&[][..], &[Resource::Camera, Resource::Microphone][..]] {
            let perfil = perfil_para("/home/alguien/Apps/cosa.AppImage", permitidos).unwrap();
            let reglas: Vec<&str> = perfil.lines().map(str::trim).collect();

            assert!(
                reglas.contains(&"audit deny change_profile,"),
                "falta la negación del salto de perfil:\n{perfil}"
            );
            assert!(
                !reglas.contains(&"change_profile,"),
                "el perfil permite el salto de perfil a secas:\n{perfil}"
            );
        }
    }

    /// Las negaciones siempre-on de la base que no son recursos concedibles.
    const SOCKETS_DE_MEDIOS: &[&str] = &[
        "audit deny /run/user/*/pipewire-0-priv rw,",
        "audit deny /run/user/*/pipewire-0-manager rw,",
    ];

    /// La otra puerta al mismo salto: escribir en apparmorfs (`.replace`) con
    /// `file,` y `capability,` amplios. Se mira la línea entera, no la ruta: el
    /// comentario del perfil también la nombra.
    #[test]
    fn el_perfil_de_excepcion_niega_escribir_en_apparmorfs() {
        for permitidos in [&[][..], &[Resource::Camera, Resource::Microphone][..]] {
            let perfil = perfil_para("/home/alguien/Apps/cosa.AppImage", permitidos).unwrap();
            let reglas: Vec<&str> = perfil.lines().map(str::trim).collect();

            assert!(
                reglas.contains(&"audit deny /sys/kernel/security/apparmor/** w,"),
                "falta la negación de escritura en apparmorfs:\n{perfil}"
            );
        }
    }

    /// Los sockets privilegiados de PipeWire se niegan siempre, con o sin
    /// recursos concedidos: el perfil general los niega y la tabla `NEGACIONES`
    /// no, así que sin esto una excepción los reabría.
    #[test]
    fn el_perfil_de_excepcion_niega_siempre_los_sockets_de_medios() {
        for permitidos in [&[][..], &[Resource::Camera][..]] {
            let perfil = perfil_para("/home/alguien/Apps/cosa.AppImage", permitidos).unwrap();
            let reglas: Vec<&str> = perfil.lines().map(str::trim).collect();

            for regla in SOCKETS_DE_MEDIOS {
                assert!(
                    reglas.contains(regla),
                    "falta la negación `{regla}` con {permitidos:?}:\n{perfil}"
                );
            }
        }
    }

    /// El socket del llavero es de Credentials, como el de ssh-agent: sin
    /// concederlas se niega y con ellas se levanta. Se mira la línea entera y
    /// no la tabla, para que quitarla de `NEGACIONES` rompa la prueba.
    #[test]
    fn el_socket_del_llavero_se_niega_sin_credenciales_y_se_levanta_con_ellas() {
        let regla = "audit deny /run/user/*/vasak-keyring/** rw,";
        for permitidos in [&[][..], &[Resource::Camera][..]] {
            let perfil = perfil_para("/home/alguien/Apps/cosa.AppImage", permitidos).unwrap();
            assert!(
                perfil.lines().map(str::trim).any(|l| l == regla),
                "falta la negación del socket del llavero con {permitidos:?}:\n{perfil}"
            );
        }
        let con =
            perfil_para("/home/alguien/Apps/cosa.AppImage", &[Resource::Credentials]).unwrap();
        assert!(
            !con.lines().map(str::trim).any(|l| l == regla),
            "con Credentials concedido el socket del llavero sigue negado:\n{con}"
        );
    }

    /// El agente renderiza texto no confiable con WebKit y su perfil estático
    /// es la única contención: cada negación de credenciales que genera el
    /// demonio tiene que estar también ahí, o una regla nueva (o una que se
    /// olvidó, como la del socket del llavero) deja al agente más abierto que
    /// una aplicación común.
    #[test]
    fn el_perfil_del_agente_niega_todas_las_credenciales_que_niega_el_demonio() {
        let agente = include_str!("../../packaging/vasak-permissions-agent.apparmor");
        let reglas: Vec<&str> = agente.lines().map(str::trim).collect();
        let (_, credenciales) = NEGACIONES
            .iter()
            .find(|(r, _)| *r == Resource::Credentials)
            .unwrap();

        for regla in *credenciales {
            assert!(
                reglas.contains(regla),
                "al perfil del agente le falta `{regla}`"
            );
        }
    }

    /// El caso real: el AppImage del equipo de pruebas tiene espacios.
    #[test]
    fn una_ruta_con_espacios_se_acepta_y_queda_entre_comillas() {
        let perfil = perfil_para(
            "/home/pato/Apps/App Monitor_0.1.0.AppImage",
            &[Resource::Camera, Resource::Microphone],
        )
        .unwrap();
        assert!(perfil.contains(r#""/home/pato/Apps/App Monitor_0.1.0.AppImage""#));
    }

    /// Lo importante de todo el módulo. Una ruta con comodines produciría una
    /// excepción que cubre aplicaciones que nadie autorizó.
    /// El motivo de todo este cambio: permitir la cámara no puede regalar el
    /// micrófono de yapa.
    #[test]
    fn permitir_uno_no_permite_el_otro() {
        let solo_camara = perfil_para("/home/x/a.AppImage", &[Resource::Camera]).unwrap();
        assert!(
            !solo_camara.contains("/dev/video"),
            "sigue negando la cámara, que es lo que se permitió"
        );
        assert!(
            solo_camara.contains("deny /dev/snd/pcmC*D*c"),
            "dejó de negar el micrófono, que nadie permitió"
        );
    }

    #[test]
    fn permitir_el_microfono_es_simetrico() {
        let solo_micro = perfil_para("/home/x/a.AppImage", &[Resource::Microphone]).unwrap();
        assert!(solo_micro.contains("deny /dev/video*"));
        assert!(!solo_micro.contains("/dev/snd"));
    }

    /// Una excepción sin nada permitido no tiene sentido, pero si llegara no
    /// puede terminar concediendo: tiene que negar todo lo que el general niega.
    #[test]
    fn una_excepcion_vacia_no_concede_nada() {
        let ninguno = perfil_para("/home/x/a.AppImage", &[]).unwrap();
        assert!(ninguno.contains("deny /dev/video*"));
        assert!(ninguno.contains("deny /dev/snd/pcmC*D*c"));
    }

    /// Y el caso completo sí devuelve todo.
    ///
    /// «Completo» se recorre desde la tabla y no se escribe a mano: con la
    /// lista fija, agregar una negación nueva dejaba esta prueba pasando por
    /// la razón equivocada —seguiría permitiendo sólo dos cosas y afirmando
    /// que no queda ninguna negación—. Pasó al sumar las credenciales.
    #[test]
    fn permitirlo_todo_no_deja_ninguna_negacion() {
        let todos: Vec<Resource> = NEGACIONES.iter().map(|(r, _)| r.clone()).collect();
        let completo = perfil_para("/home/x/a.AppImage", &todos).unwrap();
        // El salto de perfil y la escritura en apparmorfs se niegan siempre,
        // concedido lo que se conceda.
        let incondicionales = [
            "audit deny change_profile,",
            "audit deny /sys/kernel/security/apparmor/** w,",
        ];
        let resto: Vec<&str> = completo
            .lines()
            .filter(|l| l.contains("deny"))
            .filter(|l| {
                !incondicionales.contains(&l.trim()) && !SOCKETS_DE_MEDIOS.contains(&l.trim())
            })
            .collect();
        assert!(
            resto.is_empty(),
            "quedó una negación con todo permitido: {resto:?}\n{completo}"
        );
    }

    /// Una excepción vacía tiene que negar **todo** lo de la tabla, no sólo lo
    /// que alguien se acordó de listar acá.
    #[test]
    fn una_excepcion_vacia_niega_todo_lo_de_la_tabla() {
        let ninguno = perfil_para("/home/x/a.AppImage", &[]).unwrap();
        for (_, reglas) in NEGACIONES {
            for regla in *reglas {
                assert!(ninguno.contains(regla), "falta en el perfil: {regla}");
            }
        }
    }

    #[test]
    fn las_rutas_con_comodines_se_rechazan() {
        for ruta in [
            "/home/x/todo*.AppImage",
            "/home/x/cosa?.AppImage",
            "/home/x/[ab].AppImage",
            "/home/x/{a,b}.AppImage",
        ] {
            assert!(
                matches!(perfil_para(ruta, &[]), Err(Motivo::CaracterAmbiguo(_))),
                "se aceptó una ruta con comodín: {ruta}"
            );
        }
    }

    /// Una comilla o una barra invertida romperían el entrecomillado y podrían
    /// convertir el resto de la ruta en otra cosa.
    #[test]
    fn las_rutas_que_romperian_la_sintaxis_se_rechazan() {
        assert!(perfil_para("/home/x/co\"sa.AppImage", &[]).is_err());
        assert!(perfil_para(
            "/home/x/co\\sa.AppImage",
            &[Resource::Camera, Resource::Microphone]
        )
        .is_err());
        assert!(perfil_para(
            "/home/x/dos\nlineas",
            &[Resource::Camera, Resource::Microphone]
        )
        .is_err());
    }

    #[test]
    fn una_ruta_relativa_no_sirve_de_enganche() {
        assert_eq!(
            perfil_para("cosa.AppImage", &[Resource::Camera, Resource::Microphone]),
            Err(Motivo::NoEsAbsoluta)
        );
        assert_eq!(
            perfil_para("", &[Resource::Camera, Resource::Microphone]),
            Err(Motivo::NoEsAbsoluta)
        );
    }

    /// Dos rutas distintas no pueden compartir nombre de perfil: la segunda
    /// excepción pisaría a la primera y permitiría algo que nadie autorizó.
    #[test]
    fn rutas_distintas_dan_nombres_distintos() {
        let a = nombre_de("/a/b");
        let b = nombre_de("/a_b");
        assert_ne!(a, b, "dos rutas distintas colisionaron en el mismo nombre");

        let con_espacio = nombre_de("/x/App Monitor");
        let con_guion = nombre_de("/x/App-Monitor");
        assert_ne!(con_espacio, con_guion);
    }

    #[test]
    fn el_nombre_no_lleva_caracteres_raros() {
        let nombre = nombre_de("/home/pato/Apps/App Monitor_0.1.0.AppImage");
        assert!(
            nombre
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'),
            "el nombre del perfil quedó con caracteres que AppArmor no acepta: {nombre}"
        );
    }

    /// Una identidad del portal no puede tener perfil, y eso es correcto.
    ///
    /// Esta prueba existe para sostener la rama que `set_permission` tiene del
    /// otro lado. `portal:com.google.Chrome` no es una ruta absoluta, así que
    /// acá se rechaza —bien rechazado: no hay archivo al que enganchar un
    /// perfil—. Pero si el camino de la pantalla no la saltara antes de llegar,
    /// ese rechazo volvería como «no se pudo guardar la decisión» y el
    /// interruptor de Configuración fallaría siempre.
    ///
    /// O sea: el día que alguien saque esa rama, esto sigue en verde y la
    /// pantalla se rompe. Por eso el comentario está en los dos lados.
    #[test]
    fn una_identidad_del_portal_no_tiene_perfil() {
        let key =
            vasak_permissions_protocol::portal_key("com.google.Chrome").expect("identidad válida");

        assert_eq!(
            perfil_para(&key, &[Resource::Camera]),
            Err(Motivo::NoEsAbsoluta)
        );
    }

    /// Con un contenido previo capturado, restaurar deja el archivo EXACTO como
    /// estaba, pisando lo que se escribió después.
    #[test]
    fn restaurar_archivo_devuelve_el_contenido_previo_exacto() {
        let dir = tempfile::tempdir().unwrap();
        let archivo = dir.path().join("vasak-perfil");
        let viejo = b"perfil viejo \xff\x00 con otros grants\n";
        std::fs::write(&archivo, viejo).unwrap();
        let capturado = std::fs::read(&archivo).unwrap();

        std::fs::write(&archivo, b"perfil nuevo que concede").unwrap();
        restaurar_archivo(&archivo, Some(&capturado));

        assert_eq!(std::fs::read(&archivo).unwrap(), viejo);
    }

    /// Si el archivo no existía antes, restaurar lo borra: no puede quedar un
    /// perfil rechazado que el cargador tomaría al arrancar.
    /// Si la escritura del perfil nuevo falla a mitad de camino (disco lleno,
    /// error de E/S), el archivo ya quedó truncado: `aplicar_en` tiene que
    /// devolverlo a su contenido previo exacto antes de dar el error, o el
    /// cargador del sistema tomaría un perfil a medias en el próximo arranque.
    ///
    /// El fallo se fuerza con `RLIMIT_FSIZE` (EFBIG tras truncar). El límite es
    /// del proceso, así que la prueba se relanza a sí misma como subproceso y el
    /// resto de la suite no lo ve.
    #[test]
    fn aplicar_restaura_el_perfil_previo_si_la_escritura_falla_a_mitad() {
        const MARCA: &str = "VASAK_PRUEBA_ESCRITURA_EFBIG";
        const NOMBRE: &str =
            "excepcion::tests::aplicar_restaura_el_perfil_previo_si_la_escritura_falla_a_mitad";

        if std::env::var_os(MARCA).is_none() {
            let salida = std::process::Command::new(std::env::current_exe().unwrap())
                .args([NOMBRE, "--exact", "--nocapture", "--test-threads=1"])
                .env(MARCA, "1")
                .output()
                .unwrap();
            assert!(
                salida.status.success(),
                "el subproceso falló:\n{}\n{}",
                String::from_utf8_lossy(&salida.stdout),
                String::from_utf8_lossy(&salida.stderr)
            );
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let binario = "/usr/bin/vasak-connect";
        let archivo = dir.path().join(nombre_de(binario));
        // Más corto que el límite: restaurarlo tiene que poder escribirse.
        let previo = b"perfil previo \xff\x00 con grants de otro usuario\n";
        std::fs::write(&archivo, previo).unwrap();

        let completo = perfil_para(binario, &[Resource::Camera]).unwrap();
        assert!(
            completo.len() > 200,
            "el perfil nuevo tiene que exceder el límite"
        );

        // Sin SIGXFSZ ignorada, el kernel mata el proceso en vez de dar EFBIG.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let limite = libc::rlimit {
                rlim_cur: 100,
                rlim_max: 100,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limite), 0);
        }

        // El parser nunca se alcanza: la escritura falla antes (RLIMIT_FSIZE).
        let resultado = aplicar_en(
            dir.path(),
            std::path::Path::new("/bin/false"),
            binario,
            &[Resource::Camera],
        );

        let error = resultado.expect_err("la escritura tenía que fallar");
        assert!(error.contains("no se pudo escribir"), "otro error: {error}");
        assert_eq!(
            std::fs::read(&archivo).unwrap(),
            previo,
            "el archivo tiene que conservar exactamente el perfil previo"
        );
    }

    #[test]
    fn restaurar_archivo_sin_previo_borra_el_archivo() {
        let dir = tempfile::tempdir().unwrap();
        let archivo = dir.path().join("vasak-perfil");
        std::fs::write(&archivo, b"perfil nuevo que concede").unwrap();

        restaurar_archivo(&archivo, None);

        assert!(!archivo.exists());
    }

    /// Restaurar «nada» sobre un archivo que ya no está no es un error ni un panic.
    #[test]
    fn restaurar_archivo_sin_previo_y_sin_archivo_no_falla() {
        let dir = tempfile::tempdir().unwrap();
        restaurar_archivo(&dir.path().join("no-existe"), None);
    }

    /// Sin perfil en disco, `leer_perfil` devuelve `None` (no un error).
    #[test]
    fn leer_perfil_sin_archivo_devuelve_none() {
        let ruta = "/opt/vasak-prueba-inexistente/sin-perfil-4f9a1c";
        assert!(matches!(
            leer_perfil_en(std::path::Path::new(DIRECTORIO), ruta),
            Ok(None)
        ));
    }

    /// Un error de lectura distinto de «no existe» se propaga: no se confunde con
    /// «no había perfil», o un deshacer posterior borraría uno que sí existía.
    /// Un nombre más largo que NAME_MAX provoca ENAMETOOLONG, no NotFound.
    #[test]
    fn leer_perfil_propaga_un_error_distinto_de_no_encontrado() {
        let ruta = format!("/opt/{}", "a".repeat(400));
        assert!(leer_perfil_en(std::path::Path::new(DIRECTORIO), &ruta).is_err());
    }

    /// Restaurar «no había archivo» cuando tampoco hay archivo es un `Ok` directo,
    /// sin invocar a `apparmor_parser`.
    #[test]
    fn restaurar_perfil_sin_previo_y_sin_archivo_es_ok() {
        let ruta = "/opt/vasak-prueba-inexistente/sin-perfil-4f9a1c";
        assert_eq!(
            restaurar_perfil_en(
                std::path::Path::new(DIRECTORIO),
                std::path::Path::new("apparmor_parser"),
                ruta,
                None
            ),
            Ok(())
        );
    }
}
