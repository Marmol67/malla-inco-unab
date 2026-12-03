# malla-inco-unab
## Seguridad de los archivos subidos
- Solo se aceptan PDF e imágenes (PNG, JPG, WebP), hasta 10 MB.
- `supabase/seguridad.sql`: columnas de escaneo, buckets restringidos y la regla "solo se aprueba lo que salió limpio".
- `supabase/functions/escanear`: función que verifica el tipo real del archivo, busca elementos activos en PDF y consulta VirusTotal (secreto `VT_API_KEY`).

## Feedback
- Botón "Feedback" en la página; los mensajes se guardan en la tabla `feedback` (`supabase/feedback.sql`).
- Cualquiera puede enviar; solo la persona administradora los lee en `/admin.html`.

## Instalar como app
- `manifest.webmanifest`, `sw.js` e `icons/`: ícono de la pestaña, instalación en Android/PC y en iPhone, y funcionamiento sin conexión (la malla y el avance siguen disponibles).
