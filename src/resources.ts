/**
 * Qué recursos sabe describir este diálogo.
 *
 * Los textos viven en el catálogo de idiomas, bajo `resources.<id>`, y no acá:
 * es lo que se le muestra a alguien para decidir si una aplicación puede usar
 * su cámara, y tiene que estar en el idioma de la sesión.
 *
 * Esta lista queda porque hace falta saber si un recurso es conocido: con un id
 * que no está en el catálogo, pedir su texto devolvería la clave cruda —
 * `resources.loquesea.title`— en la pantalla donde menos se puede permitir.
 */
export const KNOWN_RESOURCES = [
	'camera',
	'microphone',
	'screen-capture',
	// Usar un teléfono o una tablet como segunda pantalla extendida del
	// escritorio. Lo pide `vasak-connect` y lo hace cumplir él mismo consultando
	// este permiso: es consentimiento, no una frontera del sistema (igual que
	// `files` y `web`).
	'second-screen',
	'location',
	'input-capture',
	// Inyectar eventos de puntero (mover, clic, scroll): lo pide vasak-connect para
	// el KVM (teléfono→PC). El teclado es un segundo corte con su propio
	// consentimiento. Es el reverso de `input-capture`, que sólo lee el teclado.
	'input',
	'account.email',
	'account.calendar',
	'account.contacts',
	'account.chat',
	'account.drive',
	'account.tasks',
	// Leer lo que el sincronizador guardó en el almacén local. Otra pregunta que
	// la de `account.*`: no llega a la cuenta, sólo a lo que ya se bajó.
	'store.email',
	'store.calendar',
	'store.contacts',
	// Más angosto que `store.email`: sólo el historial de correo con una
	// dirección —fechas, asuntos y direcciones, sin los cuerpos—, para la ficha
	// de un contacto.
	'store.email.interactions',
	// Leer y buscar archivos del usuario dentro del alcance que elige (la
	// habilidad de archivos de Lince). Consentimiento grueso; qué carpetas lo
	// lleva la config de Lince.
	'files',
	// Buscar en la web y leer páginas por cuenta del usuario (la habilidad web de
	// Lince). Como `files`: consentimiento y visibilidad, no una frontera.
	'web',
	// Leer la salud del sistema —unidades que fallaron, crashes recientes, rutas
	// de ejecutables— para diagnosticar problemas (la habilidad de diagnóstico de
	// Lince). Como `files` y `web`: consentimiento y visibilidad, no una frontera.
	'diagnostics',
	// Leer el estado del sistema —uso de CPU y memoria, batería, red y procesos en
	// ejecución— para responder (la habilidad de estado de Lince). Como `files` y
	// `web`: consentimiento y visibilidad, no una frontera.
	'status',
	// Leer los registros de la sesión y del sistema —el journal— para diagnosticar
	// problemas (la habilidad de logs de Lince). Un solo recurso para los dos
	// journals; el corte real del journal de sistema es el grupo `systemd-journal`,
	// no este permiso. Como `files` y `web`: consentimiento y visibilidad, no una
	// frontera.
	'logs',
] as const;

export type KnownResource = (typeof KNOWN_RESOURCES)[number];

/** Si este id tiene textos en el catálogo. */
export function isKnownResource(id: string): id is KnownResource {
	return (KNOWN_RESOURCES as readonly string[]).includes(id);
}
