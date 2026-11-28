// functions/api/threats.js

const COUNTRIES = {
  US: { name: "United States", lat: 39.8, lon: -98.5 },
  CN: { name: "China",         lat: 35.8, lon: 104.1 },
  RU: { name: "Russia",        lat: 61.5, lon: 105.3 },
  DE: { name: "Germany",       lat: 51.1, lon: 10.4 },
  GB: { name: "United Kingdom",lat: 55.3, lon: -3.4 },
  FR: { name: "France",        lat: 46.2, lon: 2.2 },
  BR: { name: "Brazil",        lat: -14.2, lon: -51.9 },
  IN: { name: "India",         lat: 20.5, lon: 78.9 },
  JP: { name: "Japan",         lat: 36.2, lon: 138.2 },
  KR: { name: "South Korea",   lat: 35.9, lon: 127.7 },
  NL: { name: "Netherlands",   lat: 52.1, lon: 5.2 },
  SG: { name: "Singapore",     lat: 1.3,  lon: 103.8 },
  AU: { name: "Australia",     lat: -25.2, lon: 133.7 },
  CA: { name: "Canada",        lat: 56.1, lon: -106.3 },
  UA: { name: "Ukraine",       lat: 48.3, lon: 31.1 },
  VN: { name: "Vietnam",       lat: 14.0, lon: 108.2 },
  ID: { name: "Indonesia",     lat: -0.7, lon: 113.9 },
  HK: { name: "Hong Kong",     lat: 22.3, lon: 114.1 },
  TW: { name: "Taiwan",        lat: 23.6, lon: 120.9 },
  TR: { name: "Turkey",        lat: 38.9, lon: 35.2 },
  IR: { name: "Iran",          lat: 32.4, lon: 53.6 },
  PL: { name: "Poland",        lat: 51.9, lon: 19.1 },
  IT: { name: "Italy",         lat: 41.8, lon: 12.5 },
  ES: { name: "Spain",         lat: 40.4, lon: -3.7 }
};

const CODES = Object.keys(COUNTRIES);
const pickRandom = (arr) => arr[Math.floor(Math.random() * arr.length)];

// Extract IPv4 and port from ThreatFox IOCs like "103.163.214.232:2052"
function parseIocNetwork(iocStr) {
  const match = String(iocStr || "").match(/(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?/);
  if (match) return { ip: match[1], port: Number(match[2]) || 443 };
  return { ip: "198.51.100.1", port: 443 };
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
    const [originRes, targetRes, foxRes] = await Promise.all([
      fetch("https://api.cloudflare.com/client/v4/radar/attacks/layer3/top/locations/origin?dateRange=1d&limit=10", {
        headers: { Authorization: `Bearer ${cfToken}` }
      }),
      fetch("https://api.cloudflare.com/client/v4/radar/attacks/layer3/top/locations/target?dateRange=1d&limit=10", {
        headers: { Authorization: `Bearer ${cfToken}` }
      }),
      fetch("https://threatfox-api.abuse.ch/api/v1/", {
        method: "POST",
        headers: { "Auth-Key": abuseKey, "Content-Type": "application/json" },
        body: JSON.stringify({ query: "get_iocs", days: 1 })
      })
    ]);

    const [originJson, targetJson, foxJson] = await Promise.all([
      originRes.json(),
      targetRes.json(),
      foxRes.json()
    ]);

    const events = [];
    const origins = originJson?.result?.top_0 || [];
    const targets = targetJson?.result?.top_0 || [];

    // 1. Cloudflare Radar L3 DDoS events
    if (origins.length && targets.length) {
      for (let i = 0; i < 12; i++) {
        const src = origins[i % origins.length];
        const dst = targets[(i + 2) % targets.length];
        const srcCode = src.originCountryAlpha2;
        const dstCode = dst.targetCountryAlpha2;

        if (COUNTRIES[srcCode] && COUNTRIES[dstCode] && srcCode !== dstCode) {
          const s = COUNTRIES[srcCode];
          const d = COUNTRIES[dstCode];
          events.push({
            id: `cf-${Date.now()}-${i}`,
            type: "ddos",
            severity: parseFloat(src.value) > 10 ? "high" : "medium",
            ip: `192.0.2.${(i * 17 + 10) % 250}`,
            port: 443,
            proto: "UDP",
            origin: { code: srcCode, name: src.originCountryName || s.name, country: src.originCountryName || s.name, lat: s.lat, lon: s.lon },
            target: { code: dstCode, name: dst.targetCountryName || d.name, country: dst.targetCountryName || d.name, lat: d.lat, lon: d.lon },
            detail: `L3 DDoS (${parseFloat(src.value).toFixed(1)}% global share)`,
            timestamp: new Date().toISOString()
          });
        }
      }
    }

    // 2. Abuse.ch ThreatFox Malware / C2 events
    const iocs = Array.isArray(foxJson?.data) ? foxJson.data.slice(0, 10) : [];
    for (let i = 0; i < iocs.length; i++) {
      const ioc = iocs[i];
      const srcCode = pickRandom(CODES);
      const dstCode = pickRandom(CODES.filter((c) => c !== srcCode));
      const s = COUNTRIES[srcCode];
      const d = COUNTRIES[dstCode];
      const net = parseIocNetwork(ioc.ioc);

      events.push({
        id: `tf-${ioc.id || i}`,
        type: ioc.threat_type === "botnet_cc" ? "malware" : "exploit",
        severity: (ioc.confidence_level || 50) >= 75 ? "critical" : "high",
        ip: net.ip,
        port: net.port,
        proto: "TCP",
        origin: { code: srcCode, name: s.name, country: s.name, lat: s.lat, lon: s.lon },
        target: { code: dstCode, name: d.name, country: d.name, lat: d.lat, lon: d.lon },
        detail: `${ioc.malware_printable || "Malware"} (${ioc.ioc})`,
        timestamp: ioc.first_seen || new Date().toISOString()
      });
    }

    return new Response(JSON.stringify({ events, updatedAt: new Date().toISOString() }), {
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "public, max-age=60"
      }
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: err.message }), {
      status: 502,
      headers: { "Content-Type": "application/json" }
    });
  }
}