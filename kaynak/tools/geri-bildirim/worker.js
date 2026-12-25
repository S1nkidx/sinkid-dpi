// Sinkid DPI geri bildirim aracısı (Cloudflare Worker).
// Programdan gelen mesajı denetler ve Discord kanalına iletir. Webhook adresi yalnızca
// burada, WEBHOOK adlı gizli değişkende durur; programa ya da depoya asla yazılmaz.

const KINDS = {
  bug: ["Sorun", 0xd9534f],
  idea: ["Öneri", 0x4f9dd9],
  question: ["Soru", 0xd9a74f],
};
const MAX_BODY = 16000;
const WINDOW = 10 * 60 * 1000;
const PER_PERSON = 3; // 10 dakikada
const TOTAL = 60; // 10 dakikada, herkes için

// Yalnızca bellekte tutulur, hiçbir yere yazılmaz ve Discord'a gönderilmez.
let recent = [];

function tooMany(ip) {
  const now = Date.now();
  recent = recent.filter((r) => now - r.at < WINDOW);
  if (recent.length >= TOTAL || recent.filter((r) => r.ip === ip).length >= PER_PERSON) return true;
  recent.push({ ip, at: now });
  return false;
}

// Kod bloğu içinde gösterilir: bağlantı, etiket ya da biçimlendirme çalışmaz.
const block = (s) => "```\n" + s.replaceAll("`", "'") + "\n```";
const text = (v, max) => (typeof v === "string" ? v.trim().slice(0, max) : "");
const reply = (status) => new Response(null, { status });

export default {
  async fetch(request, env) {
    if (request.method !== "POST") return reply(405);
    if (Number(request.headers.get("content-length") || 0) > MAX_BODY) return reply(413);
    let b;
    try {
      const raw = await request.text();
      if (raw.length > MAX_BODY) return reply(413);
      b = JSON.parse(raw);
    } catch {
      return reply(400);
    }
    const kind = b && Object.hasOwn(KINDS, b.kind) ? KINDS[b.kind] : null;
    const message = text(b?.message, 1500);
    if (!kind || message.length < 3) return reply(400);
    if (tooMany(request.headers.get("cf-connecting-ip") || "?")) return reply(429);

    const fields = [];
    const email = text(b.email, 120);
    const report = text(b.report, 1000);
    if (email) fields.push({ name: "E-posta", value: block(email) });
    if (report) fields.push({ name: "Rapor", value: block(report) });
    const version = text(b.version, 20).replace(/[^\w.-]/g, "");
    const lang = text(b.lang, 5).replace(/[^\w-]/g, "");

    const r = await fetch(env.WEBHOOK, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        username: "Sinkid DPI",
        allowed_mentions: { parse: [] },
        embeds: [{ title: kind[0], color: kind[1], description: block(message), fields, footer: { text: `Sürüm ${version}, dil ${lang}` } }],
      }),
    });
    return reply(r.ok ? 204 : r.status === 429 ? 429 : 502);
  },
};
