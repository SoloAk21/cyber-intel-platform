// controllers/services/ipqualityscore.js
const axios = require("axios");

async function checkIPQualityScore(ip) {
  if (!process.env.IPQUALITYSCORE_API_KEY)
    return { error: "IPQS API key not configured" };

  try {
    const res = await axios.get(
      `https://ipqualityscore.com/api/json/ip/${process.env.IPQUALITYSCORE_API_KEY}/${ip}`,
      {
        params: {
          strictness: 1,
          allow_public_access_points: true,
          fast: true,
        },
        timeout: 8000,
      },
    );

    const data = res.data;
    return {
      proxy: data.proxy || false,
      vpn: data.vpn || false,
      tor: data.tor || false,
      fraudScore: data.fraud_score || 0,
      recentAbuse: data.recent_abuse || false,
      country: data.country_code,
    };
  } catch (err) {
    console.error("IPQS Error:", err.message);
    return { error: err.message, fraudScore: 0 };
  }
}

module.exports = { checkIPQualityScore };
