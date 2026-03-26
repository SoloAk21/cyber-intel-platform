// controllers/services/threatfox.js
const axios = require("axios");

async function checkThreatFox(ioc) {
  try {
    const res = await axios.post(
      "https://threatfox-api.abuse.ch/api/v1/",
      {
        query: "search_ioc",
        search_term: ioc,
      },
      {
        timeout: 8000,
      },
    );

    return res.data;
  } catch (err) {
    console.error("ThreatFox Error:", err.message);
    return { error: err.message };
  }
}

module.exports = { checkThreatFox };
