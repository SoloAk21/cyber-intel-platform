// controllers/services/greynoise.js
const axios = require("axios");

async function checkGreyNoise(ip) {
  if (!ip) return { error: "IP required" };

  try {
    const res = await axios.get(`https://api.greynoise.io/v3/community/${ip}`, {
      timeout: 8000,
    });

    const data = res.data;
    return {
      found: data.seen || false,
      classification: data.classification || "unknown",
      noise: data.noise || false,
      riot: data.riot || false,
      trustLevel: data.trust_level || null,
      lastSeen: data.last_seen || null,
    };
  } catch (err) {
    console.error("GreyNoise Error:", err.message);
    return { error: err.message, classification: "unknown" };
  }
}

module.exports = { checkGreyNoise };
