// controllers/services/alienvault.js
const axios = require("axios");

async function checkAlienVault(ip) {
  if (!process.env.ALIENVAULT_API_KEY)
    return { error: "AlienVault OTX API key not configured" };

  try {
    const res = await axios.get(
      `https://otx.alienvault.com/api/v1/indicator/IPv4/${ip}`,
      {
        headers: { "X-OTX-API-KEY": process.env.ALIENVAULT_API_KEY },
        timeout: 8000,
      },
    );

    const data = res.data;
    return {
      pulseCount: data.pulse_info?.count || 0,
      tags: data.tags || [],
      reputation: data.reputation || null,
    };
  } catch (err) {
    console.error("AlienVault Error:", err.message);
    return { error: err.message, pulseCount: 0 };
  }
}

module.exports = { checkAlienVault };
