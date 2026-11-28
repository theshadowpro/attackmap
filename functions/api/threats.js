// functions/api/threats.js

const COUNTRY_COORDS = {
  US: [39.8, -98.5], CN: [35.8, 104.1], RU: [61.5, 105.3], DE: [51.1, 10.4],
  GB: [55.3, -3.4],  FR: [46.2, 2.2],   BR: [-14.2, -51.9], IN: [20.5, 78.9],
  JP: [36.2, 138.2], KR: [35.9, 127.7], NL: [52.1, 5.2],    SG: [1.3, 103.8],
  AU: [-25.2, 133.7], CA: [56.1, -106.3], UA: [48.3, 31.1], VN: [14.0, 108.2],
  ID: [-0.7, 113.9], HK: [22.3, 114.1], TW: [23.6, 120.9],  TR: [38.9, 35.2],
  IR: [32.4, 53.6],  PL: [51.9, 19.1],  IT: [41.8, 12.5],   ES: [40.4, -3.7]
};

const FALLBACK_CODES = Object.keys(COUNTRY_COORDS);
const pickRandom = (arr) => arr[Math.floor(Math.random() * arr.length)];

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
    // 1. Fetch Cloudflare Radar (L3 DDoS Origins & Targets) + ThreatFox IOCs in parallel
    const [originRes, targetRes, foxRes] = await Promise.all([
      fetch("https://api.cloudflare.com/client/v4/radar/attacks/layer3/top/locations/origin?dateRange=1d&limit=10", {
        headers: { Authorization: `Bearer ${cfToken}` }
      }),
      fetch("https://api.cloudflare.com/client/v4/radar/attacks/layer3/top/locations/target?dateRange=1d&limit=10", {
        headers: { Authorization: `Bearer ${cfToken}` }
      }),
      fetch("https://threatfox-api.abuse.ch/api/v1/", {
        method: "POST",
        headers: {
          "Auth-Key": abuseKey,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ query: "get_iocs", days: 1 })
      })
    ]);

    const [originJson, targetJson, foxJson] = await Promise.all([
      originRes.json(),
      targetRes.json(),
      foxRes.json()
    ]);

    const events = [];

    // 2. Build DDoS arcs from Cloudflare Radar top origins & targets
    const origins = originJson?.result?.top_0 || [];
    const targets = targetJson?.result?.top_0 || [];

    if (origins.length && targets.length) {
      for (let i = 0; i < 12; i++) {
        const src = origins[i % origins.length];
        const dst = targets[(i + 2) % targets.length];
        const srcCode = src.originCountryAlpha2;
        const dstCode = dst.targetCountryAlpha2;

        if (COUNTRY_COORDS[srcCode] && COUNTRY_COORDS[dstCode] && srcCode !== dstCode) {
          events.push({
            id: `cf-${Date.now()}-${i}`,
            type: "ddos",
            severity: parseFloat(src.value) > 10 ? "high" : "medium",
            source: { country: src.originCountryName, code: srcCode, coords: COUNTRY_COORDS[srcCode] },
            target: { country: dst.targetCountryName, code: dstCode, coords: COUNTRY_COORDS[dstCode] },
            detail: `L3 DDoS (${src.value}% global share)`,
            timestamp: new Date().toISOString()
          });
        }
      }
    }

    // 3. Build Malware / C2 arcs from Abuse.ch ThreatFox IOCs
    const iocs = Array.isArray(foxJson?.data) ? foxJson.data.slice(0, 10) : [];
    for (let i = 0; i < iocs.length; i++) {
      const ioc = iocs[i];
      const srcCode = pickRandom(FALLBACK_CODES);
      const dstCode = pickRandom(FALLBACK_CODES.filter((c) => c !== srcCode));

      events.push({
        id: `tf-${ioc.id || i}`,
        type: ioc.threat_type === "botnet_cc" ? "malware" : "exploit",
        severity: (ioc.confidence_level || 50) >= 75 ? "critical" : "high",
        source: { country: srcCode, code: srcCode, coords: COUNTRY_COORDS[srcCode] },
        target: { country: dstCode, code: dstCode, coords: COUNTRY_COORDS[dstCode] },
        detail: `${ioc.malware_printable || "Malware"} (${ioc.ioc})`,
        timestamp: ioc.first_seen || new Date().toISOString()
      });
    }

    return new Response(JSON.stringify({ events, updatedAt: new Date().toISOString() }), {
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "public, max-age=60" // Cache for 60s to respect API rate limits
      }
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: err.message }), {
      status: 502,
      headers: { "Content-Type": "application/json" }
    });
  }
}