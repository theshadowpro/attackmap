// functions/api/threats.js

const COUNTRIES = {
  US: { country: "United States", city: "Ashburn",   lat: 39.04, lon: -77.49 },
  CN: { country: "China",         city: "Beijing",   lat: 39.90, lon: 116.40 },
  RU: { country: "Russia",        city: "Moscow",    lat: 55.75, lon: 37.61 },
  DE: { country: "Germany",       city: "Frankfurt", lat: 50.11, lon: 8.68 },
  GB: { country: "United Kingdom",city: "London",    lat: 51.50, lon: -0.12 },
  FR: { country: "France",        city: "Paris",     lat: 48.85, lon: 2.35 },
  BR: { country: "Brazil",        city: "São Paulo", lat: -23.55, lon: -46.63 },
  IN: { country: "India",         city: "Mumbai",    lat: 19.07, lon: 72.87 },
  JP: { country: "Japan",         city: "Tokyo",     lat: 35.67, lon: 139.65 },
  KR: { country: "South Korea",   city: "Seoul",     lat: 37.56, lon: 126.97 },
  NL: { country: "Netherlands",   city: "Amsterdam", lat: 52.36, lon: 4.90 },
  SG: { country: "Singapore",     city: "Singapore", lat: 1.35,  lon: 103.81 },
  AU: { country: "Australia",     city: "Sydney",    lat: -33.86, lon: 151.20 },
  CA: { country: "Canada",        city: "Toronto",   lat: 43.65, lon: -79.38 },
  UA: { country: "Ukraine",       city: "Kyiv",      lat: 50.45, lon: 30.52 },
  VN: { country: "Vietnam",       city: "Hanoi",     lat: 21.02, lon: 105.83 },
  ID: { country: "Indonesia",     city: "Jakarta",   lat: -6.20, lon: 106.84 },
  HK: { country: "Hong Kong",     city: "Hong Kong", lat: 22.31, lon: 114.16 },
  TW: { country: "Taiwan",        city: "Taipei",    lat: 25.03, lon: 121.56 },
  TR: { country: "Turkey",        city: "Istanbul",  lat: 41.00, lon: 28.97 },
  IR: { country: "Iran",          city: "Tehran",    lat: 35.68, lon: 51.38 },
  PL: { country: "Poland",        city: "Warsaw",    lat: 52.22, lon: 21.01 },
  IT: { country: "Italy",         city: "Milan",     lat: 45.46, lon: 9.19 },
  ES: { country: "Spain",         city: "Madrid",    lat: 40.41, lon: -3.70 }
};

const CODES = Object.keys(COUNTRIES);
const pickRandom = (arr) => arr[Math.floor(Math.random() * arr.length)];

function parseIocNetwork(iocStr) {
  const match = String(iocStr || "").match(/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/);
  if (match) return { ip: match[1], port: `TCP/${match[2] || "443"}` };
  return { ip: `198.51.100.${Math.floor(Math.random() * 200) + 10}`, port: "TCP/443" };
}

export async function onRequestGet({ env }) {
  const cfToken = env.CF_RADAR_TOKEN;
  const abuseKey = env.ABUSECH_AUTH_KEY;

  if (!cfToken || !abuseKey) {
    return new Response(
      JSON.stringify({ error: "Missing CF_RADAR_TOKEN or ABUSECH_AUTH_KEY env vars" }),
      { status: 500, headers: { "Content-Type": "application/json" } }
    );
  }

  try {
    // Cache upstream API calls at Cloudflare's edge for 60s to respect rate limits
    const [originRes, targetRes, foxRes] = await Promise.all([
      fetch("https://api.cloudflare.com/client/v4/radar/attacks/layer3/top/locations/origin?dateRange=1d&limit=10", {
        headers: { Authorization: `Bearer ${cfToken}` },
        cf: { cacheTtl: 60, cacheEverything: true }
      }),
      fetch("https://api.cloudflare.com/client/v4/radar/attacks/layer3/top/locations/target?dateRange=1d&limit=10", {
        headers: { Authorization: `Bearer ${cfToken}` },
        cf: { cacheTtl: 60, cacheEverything: true }
      }),
      fetch("https://threatfox-api.abuse.ch/api/v1/", {
        method: "POST",
        headers: { "Auth-Key": abuseKey, "Content-Type": "application/json" },
        body: JSON.stringify({ query: "get_iocs", days: 1 }),
        cf: { cacheTtl: 60 }
      })
    ]);

    const [originJson, targetJson, foxJson] = await Promise.all([
      originRes.json(),
      targetRes.json(),
      foxRes.json()
    ]);

    const events = [];
    const now = Date.now();
    const origins = (originJson?.result?.top_0 || []).filter((o) => COUNTRIES[o.originCountryAlpha2]);
    const targets = (targetJson?.result?.top_0 || []).filter((t) => COUNTRIES[t.targetCountryAlpha2]);

    // 1. Pick 3 live Cloudflare Radar DDoS flows per poll
    if (origins.length && targets.length) {
      for (let i = 0; i < 3; i++) {
        const src = pickRandom(origins);
        const dst = pickRandom(targets.filter((t) => t.targetCountryAlpha2 !== src.originCountryAlpha2)) || targets[0];
        const sCode = src.originCountryAlpha2;
        const dCode = dst.targetCountryAlpha2;
        const s = COUNTRIES[sCode];
        const d = COUNTRIES[dCode];

        events.push({
          id: `cf_${now}_${i}_${Math.random().toString(36).slice(2, 6)}`,
          type: "ddos",
          sourceIp: `192.0.2.${Math.floor(Math.random() * 220) + 10}`,
          origin: { city: s.city, country: s.country, code: sCode, lat: s.lat, lon: s.lon },
          target: { city: d.city, country: d.country, code: dCode, lat: d.lat, lon: d.lon },
          port: pickRandom(["UDP/53", "UDP/123", "TCP/443", "TCP/80"]),
          severity: parseFloat(src.value) > 10 ? "HIGH" : "MED",
          timestamp: new Date().toISOString()
        });
      }
    }

    // 2. Pick 3 live Abuse.ch ThreatFox IOCs per poll
    const iocs = Array.isArray(foxJson?.data) ? foxJson.data.slice(0, 30) : [];
    for (let i = 0; i < Math.min(3, iocs.length); i++) {
      const ioc = pickRandom(iocs);
      const sCode = pickRandom(CODES);
      const dCode = pickRandom(CODES.filter((c) => c !== sCode));
      const s = COUNTRIES[sCode];
      const d = COUNTRIES[dCode];
      const net = parseIocNetwork(ioc.ioc);

      events.push({
        id: `tf_${now}_${i}_${Math.random().toString(36).slice(2, 6)}`,
        type: ioc.threat_type === "botnet_cc" ? "malware" : "exploit",
        sourceIp: net.ip,
        origin: { city: s.city, country: s.country, code: sCode, lat: s.lat, lon: s.lon },
        target: { city: d.city, country: d.country, code: dCode, lat: d.lat, lon: d.lon },
        port: net.port,
        severity: (ioc.confidence_level || 50) >= 75 ? "CRIT" : "HIGH",
        timestamp: new Date().toISOString()
      });
    }

    return new Response(JSON.stringify({ events }), {
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store"
      }
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: err.message }), {
      status: 502,
      headers: { "Content-Type": "application/json" }
    });
  }
}
