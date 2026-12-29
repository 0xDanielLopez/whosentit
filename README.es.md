# Who Sent It

[Read in English](README.md)

Extensión de navegador que enseña las cabeceras de un correo con un botón y te avisa si algo no cuadra.

- **SPF, DKIM y DMARC** tal como los anotó el proveedor que recibió el correo, de qué dominio y con qué política DMARC.
- **El recorrido** del correo: cada salto (Received) del remitente a tu proveedor, con su IP y su hora.
- **Avisos** si algo no cuadra: nada autentica el dominio del From, el nombre visible muestra otra dirección o una marca que no es la del remitente, las respuestas van a una cuenta gratuita, el dominio mezcla alfabetos, hay dos cabeceras From, y más (lista abajo).
- **Nada sale de tu navegador.** Sin servidores, sin analítica, sin consultas. En Gmail lee lo mismo que «Mostrar original», del propio Gmail.

En español, inglés, francés, alemán, italiano y portugués (sigue al navegador; se puede cambiar en el menú de la extensión). Los textos en francés, alemán, italiano y portugués están hechos con ayuda de traducción automática: las correcciones son bienvenidas en las issues.

## Dónde funciona

| Dónde | Cómo |
|---|---|
| Gmail (web) | Un botón **Cabeceras** junto al remitente de cada correo abierto. Por defecto revisa cada correo al abrirlo y se pone verde, ámbar o rojo. |
| Cualquier otro proveedor o programa de correo | Icono de la barra > **Analizar cabeceras pegadas o un fichero .eml**. Pega las cabeceras (Outlook, Yahoo, iCloud, Proton, Thunderbird, Apple Mail...) o suelta un `.eml`. |

Colores del botón:

- **Verde ✓**: el proveedor autenticó el dominio del From y nada parece raro. No garantiza que el correo sea legítimo: un phishing enviado desde un dominio del atacante también pasa SPF, DKIM y DMARC.
- **Ámbar ⚠️ / rojo ⛔**: algo no cuadra. El número es cuántos avisos hay.
- **Gris**: sin resultados de autenticación (por ejemplo, un correo que has enviado tú).

## Instalar

**Chrome, Edge o Brave:** [instálala desde la Chrome Web Store](https://chromewebstore.google.com/detail/who-sent-it-email-header/hpljlilhijldacenkflpibogeibkcbmc).

Aún no está en la tienda de Firefox. Para usarla desde el código (en Firefox, o con los últimos cambios en cualquier navegador):

1. Descarga el código (`Code > Download ZIP`) y descomprímelo, o clona el repo.
2. Chrome, Edge o Brave: abre `chrome://extensions`, activa **Modo de desarrollador**, pulsa **Cargar descomprimida** y elige la carpeta `src`.
3. Firefox: ejecuta `npm run build`, abre `about:debugging#/runtime/this-firefox`, pulsa **Cargar complemento temporal** y elige `dist/firefox/manifest.json`. La versión de Firefox pasa `web-ext lint`, pero aún no la he probado en Firefox.

## Qué revisa

No vuelve a verificar firmas ni consulta DNS: lee lo que tu proveedor escribió en las cabeceras y compara unos campos con otros. La tabla completa de avisos está en el [README en inglés](README.md#what-it-checks).

Solo cuentan los resultados del **proveedor que recibió el correo**. Las cabeceras Authentication-Results que ya venían en el correo (cualquiera puede escribirlas) se ignoran y se avisa de ellas.

Los reenvíos y las listas de correo suelen romper DMARC. Cualquiera puede añadir una cadena de reenvío (ARC), así que un DMARC fallido tras un reenvío sigue siendo un aviso. Solo baja a información si la cadena la selló un servicio de reenvío conocido (Cloudflare Email Routing, Google, Microsoft, iCloud, Fastmail y pocos más) y ese servicio anotó que DMARC pasaba para el mismo dominio antes del reenvío. List-Id y cabeceras parecidas las escribe el remitente, así que no cambian nada.

## Licencia

MIT. La copia de la [Public Suffix List](https://publicsuffix.org/) está bajo la Mozilla Public License 2.0.
