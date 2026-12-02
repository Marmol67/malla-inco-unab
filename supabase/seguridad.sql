-- =====================================================================
-- Seguridad de archivos: solo PDF e imágenes + resultado del escaneo
-- Ejecutar en Supabase → SQL Editor (se puede repetir sin problema).
-- =====================================================================

-- 1) Columnas con el resultado del escaneo (las escribe la función "escanear")
alter table public.materiales
  add column if not exists escaneo text not null default 'pendiente'
    check (escaneo in ('pendiente','analizando','limpio','sospechoso','tipo_invalido','error')),
  add column if not exists escaneo_detalle text check (char_length(escaneo_detalle) <= 300),
  add column if not exists escaneo_sha256 text;

-- 2) Los buckets solo aceptan PDF e imágenes
update storage.buckets
set allowed_mime_types = array['application/pdf','image/png','image/jpeg','image/webp']
where id in ('pendientes','publicos');

-- 3) Solo se puede enviar lo que aún no tiene resultado de escaneo
drop policy if exists "subir pendiente" on public.materiales;
create policy "subir pendiente" on public.materiales
  for insert to anon, authenticated
  with check (estado = 'pendiente' and escaneo = 'pendiente'
              and mime in ('application/pdf','image/png','image/jpeg','image/webp')
              and public.n_pendientes() < 200);

-- 4) El admin solo puede aprobar material que salió limpio del escaneo
drop policy if exists "admin actualiza" on public.materiales;
create policy "admin actualiza" on public.materiales
  for update to authenticated
  using (public.es_admin())
  with check (public.es_admin() and (estado = 'pendiente' or escaneo = 'limpio'));

-- 5) Permisos del rol interno que usa la función "escanear" (los proyectos nuevos no los dan solos)
grant usage on schema public to service_role;
grant select, insert, update, delete on public.materiales to service_role;
grant select, insert, update, delete on public.reportes   to service_role;
grant select on public.admins to service_role;
