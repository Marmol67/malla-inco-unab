-- =====================================================================
-- Feedback de usuarios. Ejecutar en Supabase → SQL Editor (se puede repetir).
-- Cualquiera puede ENVIAR; solo la persona administradora puede LEER, marcar o borrar.
-- =====================================================================
create table if not exists public.feedback (
  id        uuid primary key default gen_random_uuid(),
  tipo      text not null check (tipo in ('error','idea','prerrequisito','otro')),
  mensaje   text not null check (char_length(mensaje) between 5 and 500),
  estrellas int  check (estrellas between 1 and 5),
  contacto  text check (char_length(contacto) <= 80),
  estado    text not null default 'nuevo' check (estado in ('nuevo','leido')),
  creado    timestamptz not null default now()
);
create index if not exists feedback_estado on public.feedback (estado, creado desc);
alter table public.feedback enable row level security;

-- Tope anti-spam: máximo 300 mensajes sin leer
create or replace function public.n_feedback_nuevos() returns int
language sql stable security definer set search_path = public as $$
  select count(*)::int from public.feedback where estado = 'nuevo';
$$;
grant execute on function public.n_feedback_nuevos() to anon, authenticated;

drop policy if exists "enviar feedback"     on public.feedback;
drop policy if exists "admin lee feedback"  on public.feedback;
drop policy if exists "admin edita feedback" on public.feedback;
drop policy if exists "admin borra feedback" on public.feedback;

create policy "enviar feedback" on public.feedback
  for insert to anon, authenticated
  with check (estado = 'nuevo' and public.n_feedback_nuevos() < 300);
create policy "admin lee feedback" on public.feedback
  for select to authenticated using (public.es_admin());
create policy "admin edita feedback" on public.feedback
  for update to authenticated using (public.es_admin()) with check (public.es_admin());
create policy "admin borra feedback" on public.feedback
  for delete to authenticated using (public.es_admin());

grant insert on public.feedback to anon;
grant select, insert, update, delete on public.feedback to authenticated;
grant select, insert, update, delete on public.feedback to service_role;
