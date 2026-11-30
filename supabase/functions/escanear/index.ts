// Edge Function "escanear": revisa un envío pendiente antes de que el administrador lo apruebe.
//   1) Solo puede llamarla una persona administradora (es_admin()).
//   2) Comprueba que el archivo es realmente PDF / PNG / JPG / WebP (bytes iniciales).
//   3) En PDF busca marcas de código activo (JavaScript, Launch, archivos incrustados).
//   4) Consulta VirusTotal por el hash; si no lo conoce, lo sube y espera el análisis.
// El resultado queda en materiales.escaneo: limpio | sospechoso | tipo_invalido | analizando | error
//
// Secretos necesarios (Supabase → Edge Functions → Secrets): VT_API_KEY
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.4";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (o: unknown, status = 200) =>
  new Response(JSON.stringify(o), { status, headers: { ...CORS, "Content-Type": "application/json" } });

const MAX_BYTES = 10 * 1024 * 1024;

function tipoReal(b: Uint8Array): string | null {
  const asc = (s: number, e: number) => String.fromCharCode(...b.slice(s, e));
  if (b.length > 8 && b[0] === 0x89 && asc(1, 4) === "PNG" && b[4] === 0x0d && b[5] === 0x0a) return "image/png";
  if (b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "image/jpeg";
  if (b.length > 12 && asc(0, 4) === "RIFF" && asc(8, 12) === "WEBP") return "image/webp";
  // El encabezado %PDF- puede aparecer dentro de los primeros 1024 bytes
  const cabeza = String.fromCharCode(...b.slice(0, 1024));
  if (cabeza.includes("%PDF-")) return "application/pdf";
  return null;
}

async function sha256(b: Uint8Array): Promise<string> {
  const h = await crypto.subtle.digest("SHA-256", b);
  return [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

function resultadoVT(stats: Record<string, number>) {
  const mal = (stats.malicious ?? 0), sus = (stats.suspicious ?? 0);
  const ok = (stats.harmless ?? 0) + (stats.undetected ?? 0);
  if (mal + sus > 0) return { estado: "sospechoso", detalle: `VirusTotal: ${mal} malicioso(s), ${sus} sospechoso(s) de ${mal + sus + ok} motores.` };
  if (ok === 0) return null; // aún sin resultados
  return { estado: "limpio", detalle: `VirusTotal: 0 detecciones en ${ok} motores.` };
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return json({ error: "método no permitido" }, 405);

  const url = Deno.env.get("SUPABASE_URL")!;
  const anon = Deno.env.get("SUPABASE_ANON_KEY") ?? "sb_publishable_mTwrxF_3-KkfCLK3OIb8Vg_3gUW3sq_"; // clave pública
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const vtKey = Deno.env.get("VT_API_KEY") ?? "";

  // 1) ¿Es administrador?
  const auth = req.headers.get("Authorization") ?? "";
  const userClient = createClient(url, anon, { global: { headers: { Authorization: auth } } });
  const ad = await userClient.rpc("es_admin");
  if (ad.error || ad.data !== true) return json({ error: "no autorizado" }, 403);

  let id = "";
  try { id = String((await req.json()).id ?? ""); } catch { /* */ }
  if (!/^[0-9a-f-]{36}$/i.test(id)) return json({ error: "id inválido" }, 400);

  const db = createClient(url, service);
  const guardar = async (escaneo: string, detalle: string, hash?: string) => {
    await db.from("materiales").update({ escaneo, escaneo_detalle: detalle.slice(0, 300), ...(hash ? { escaneo_sha256: hash } : {}) }).eq("id", id);
    return json({ escaneo, detalle });
  };

  const { data: m, error } = await db.from("materiales").select("id,estado,archivo_path,archivo_nombre,mime").eq("id", id).single();
  if (error || !m) return json({ error: "material no encontrado" }, 404);
  if (m.estado !== "pendiente") return json({ error: "ya no está pendiente" }, 409);

  // 2) Descargar y comprobar el tipo real
  const dl = await db.storage.from("pendientes").download(m.archivo_path);
  if (dl.error || !dl.data) return guardar("error", "No se pudo leer el archivo.");
  const bytes = new Uint8Array(await dl.data.arrayBuffer());
  if (bytes.length === 0 || bytes.length > MAX_BYTES) return guardar("tipo_invalido", "Tamaño fuera de rango.");

  const real = tipoReal(bytes);
  if (!real) return guardar("tipo_invalido", "El contenido no corresponde a un PDF ni a una imagen válida.");
  if (real !== m.mime) return guardar("tipo_invalido", `Declarado como ${m.mime} pero el contenido es ${real}.`);
  const ext = (m.archivo_nombre.split(".").pop() ?? "").toLowerCase();
  const extOk: Record<string, string[]> = { "application/pdf": ["pdf"], "image/png": ["png"], "image/jpeg": ["jpg", "jpeg"], "image/webp": ["webp"] };
  if (!extOk[real]?.includes(ext)) return guardar("tipo_invalido", `La extensión .${ext} no coincide con el contenido.`);

  const hash = await sha256(bytes);

  // 3) PDF: marcas de código activo
  if (real === "application/pdf") {
    const txt = new TextDecoder("latin1").decode(bytes);
    const marcas = ["/JavaScript", "/JS", "/Launch", "/EmbeddedFile", "/RichMedia", "/SubmitForm"].filter((k) => txt.includes(k));
    if (marcas.length) return guardar("sospechoso", `El PDF contiene elementos activos: ${marcas.join(", ")}.`, hash);
  }

  // 4) VirusTotal
  if (!vtKey) return guardar("error", "Falta el secreto VT_API_KEY en Supabase; no se pudo usar VirusTotal.", hash);
  const H = { "x-apikey": vtKey };

  let r = await fetch(`https://www.virustotal.com/api/v3/files/${hash}`, { headers: H });
  if (r.status === 429) return guardar("analizando", "VirusTotal pidió esperar (límite de uso). Vuelve a intentar en un minuto.", hash);
  if (r.status === 200) {
    const res = resultadoVT((await r.json()).data.attributes.last_analysis_stats ?? {});
    if (res) return guardar(res.estado, res.detalle, hash);
  }

  // No lo conoce (o no tiene resultados): subirlo
  const fd = new FormData();
  fd.append("file", new Blob([bytes], { type: real }), `${hash}.${ext}`);
  const up = await fetch("https://www.virustotal.com/api/v3/files", { method: "POST", headers: H, body: fd });
  if (up.status === 429) return guardar("analizando", "VirusTotal pidió esperar (límite de uso). Vuelve a intentar en un minuto.", hash);
  if (!up.ok) return guardar("error", `VirusTotal rechazó el envío (${up.status}).`, hash);
  const aid = (await up.json()).data.id;

  for (let i = 0; i < 9; i++) {
    await new Promise((ok) => setTimeout(ok, 5000));
    const a = await fetch(`https://www.virustotal.com/api/v3/analyses/${aid}`, { headers: H });
    if (!a.ok) continue;
    const at = (await a.json()).data.attributes;
    if (at.status === "completed") {
      const res = resultadoVT(at.stats ?? {});
      if (res) return guardar(res.estado, res.detalle, hash);
    }
  }
  return guardar("analizando", "El análisis sigue en curso. Vuelve a escanear en un momento.", hash);
});
