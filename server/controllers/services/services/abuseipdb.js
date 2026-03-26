// controllers/services/abuseipdb.js
const axios = require("axios");
const validator = require("validator");

async function checkAbuseIPDB(ip) {
  if (!validator.isIP(ip))
    return { error: "Invalid IP", abuseConfidenceScore: 0 };

  try {
    const response = await axios.get("https://api.abuseipdb.com/api/v2/check", {
      params: { ipAddress: ip, maxAgeInDays: 90 },
      headers: {
        Key: process.env.ABUSEIPDB_API_KEY,
        Accept: "application/json",
      },
      timeout: 10000,
    });

    const data = response.data.data;
    return {
      ip: data.ipAddress,
      abuseConfidenceScore: data.abuseConfidenceScore,
      country: data.countryCode,
      usageType: data.usageType,
      isWhitelisted: data.isWhitelisted,
      totalReports: data.totalReports,
    };
  } catch (err) {
    console.error("AbuseIPDB Error:", err.message);
    return { error: err.message, abuseConfidenceScore: 0 };
  }
}

module.exports = { checkAbuseIPDB };
