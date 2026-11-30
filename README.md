# malla-inco-unab
## Seguridad de los archivos subidos
- Solo se aceptan PDF e imágenes (PNG, JPG, WebP), hasta 10 MB.
- `supabase/seguridad.sql`: columnas de escaneo, buckets restringidos y la regla "solo se aprueba lo que salió limpio".
- `supabase/functions/escanear`: función que verifica el tipo real del archivo, busca elementos activos en PDF y consulta VirusTotal (secreto `VT_API_KEY`).
