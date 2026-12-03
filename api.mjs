import { getStore } from "@netlify/blobs";
import { pbkdf2Sync, randomBytes, randomInt, timingSafeEqual } from "node:crypto";

const KEY = "state";
const out = (o, s = 200) => new Response(JSON.stringify(o), {
  status: s, headers: { "content-type": "application/json", "cache-control": "no-store" }
});
const hash = (v, salt) => pbkdf2Sync(String(v), salt, 100000, 32, "sha256").toString("hex");
const secret = (v) => { const salt = randomBytes(16).toString("hex"); return { salt, hash: hash(v, salt) }; };
const same = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

// Returns an error text, or null if the PIN / event code is right. Locks for 5 minutes after 5 misses.
function check(st, kind, input) {
  const f = st.fails[kind];
  if (f.until > Date.now()) return "Չափազանց շատ սխալ փորձեր։ Սպասեք 5 րոպե։";
  const rec = st[kind];
  if (input && same(rec.hash, hash(input, rec.salt))) { f.n = 0; return null; }
  if (++f.n >= 5) { f.n = 0; f.until = Date.now() + 300000; }
  return kind === "pin" ? "Սխալ PIN։" : "Սխալ միջոցառման կոդ։";
}

// One big loop (A gives to B, B to C, ... last to A): nobody gets themselves, no dead ends.
function loop(names) {
  const a = [...names];
  for (let i = a.length - 1; i > 0; i--) { const j = randomInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; }
  const m = {};
  a.forEach((n, i) => { m[n] = a[(i + 1) % a.length]; });
  return m;
}

// Read, change, write back. If two phones write at once, the loser retries.
async function mutate(store, fn) {
  for (let i = 0; i < 6; i++) {
    const cur = await store.getWithMetadata(KEY, { type: "json" });
    const data = cur ? cur.data : null;
    const before = JSON.stringify(data);
    const { state, result } = fn(data ? structuredClone(data) : null);
    if (JSON.stringify(state) === before) return result;
    if (state === null) { await store.delete(KEY); return result; }
    const res = await store.setJSON(KEY, state, cur ? { onlyIfMatch: cur.etag } : { onlyIfNew: true });
    if (!res || res.modified !== false) return result;
  }
  throw new Error("busy");
}

const view = (st) => ({
  configured: true, codeRequired: !!st.code, names: st.names, drawn: st.names.filter((n) => st.drawn[n])
});

export default async (req) => {
  if (req.method !== "POST") return out({ error: "POST only" }, 405);
  let b;
  try { b = await req.json(); } catch { return out({ error: "Bad request" }, 400); }
  const store = getStore({ name: "secret-santa", consistency: "strong" });
  const done = (st, result) => ({ state: st, result });
  try {
    let r;
    switch (b.action) {
      case "status":
        r = await mutate(store, (st) => {
          if (!st) return done(st, { configured: false });
          if (st.code) {
            if (!b.code) return done(st, { configured: true, codeRequired: true });
            const e = check(st, "code", b.code);
            if (e) return done(st, { configured: true, codeRequired: true, error: e });
          }
          return done(st, view(st));
        });
        break;

      case "setup":
        r = await mutate(store, (st) => {
          if (st) return done(st, { error: "Վիճակահանությունն արդեն կազմակերպված է։" });
          const names = Array.isArray(b.names) ? b.names.map((x) => String(x).trim().replace(/\s+/g, " ")).filter(Boolean) : [];
          if (names.length < 3 || names.length > 60) return done(st, { error: "Մուտքագրեք 3-ից 60 անուն։" });
          if (names.some((n) => n.length > 40)) return done(st, { error: "Անունները պետք է լինեն առավելագույնը 40 նիշ։" });
          if (new Set(names.map((n) => n.toLowerCase())).size !== names.length)
            return done(st, { error: "Անունները պետք է տարբեր լինեն։ Ավելացրեք տառ, օրինակ՝ «Աննա Կ.»։" });
          if (!/^\d{4,8}$/.test(String(b.pin))) return done(st, { error: "Կազմակերպչի PIN-ը պետք է լինի 4-ից 8 թվանշան։" });
          const code = String(b.code || "").trim();
          if (code && (code.length < 3 || code.length > 40)) return done(st, { error: "Միջոցառման կոդը պետք է լինի 3-ից 40 նիշ։" });
          return done({
            pin: secret(b.pin), code: code ? secret(code) : null, names, map: loop(names),
            drawn: {}, taken: {}, fails: { pin: { n: 0, until: 0 }, code: { n: 0, until: 0 } }
          }, { ok: true });
        });
        break;

      case "reveal":
        r = await mutate(store, (st) => {
          if (!st) return done(st, { error: "Վիճակահանությունը դեռ կազմակերպված չէ։" });
          if (st.code) { const e = check(st, "code", b.code); if (e) return done(st, { error: e }); }
          if (!st.names.includes(b.name)) return done(st, { error: "Անհայտ անուն։" });
          if (st.drawn[b.name]) return done(st, { error: "Այս մարդն արդեն վիճակ է հանել։ Եթե անունը մոռացել է, դիմեք կազմակերպչին։" });
          st.drawn[b.name] = true;
          st.taken[st.map[b.name]] = true;
          return done(st, { ok: true, grandchild: st.map[b.name] });
        });
        break;

      case "organizer":
        r = await mutate(store, (st) => {
          if (!st) return done(st, { error: "Վիճակահանությունը դեռ կազմակերպված չէ։" });
          const e = check(st, "pin", b.pin);
          if (e) return done(st, { error: e });
          if (b.op === "reset") return done(null, { ok: true });
          if (b.op === "show") {
            if (!st.drawn[b.name]) return done(st, { error: "Այս մարդը դեռ վիճակ չի հանել։" });
            return done(st, { ok: true, grandchild: st.map[b.name] });
          }
          return done(st, {
            ok: true, drawn: st.names.filter((n) => st.drawn[n]),
            left: st.names.filter((n) => !st.drawn[n]).length,
            notGivenOut: st.names.filter((n) => !st.taken[n]).length
          });
        });
        break;

      default:
        return out({ error: "Unknown action" }, 400);
    }
    return out(r);
  } catch (e) {
    return out({ error: "Պահոցը զբաղված է կամ անհասանելի։ Փորձեք մի քանի վայրկյանից։" }, 500);
  }
};

export const config = { path: "/api" };
