// controllers/services/pulsedive.js
const axios = require("axios");

async function checkPulsedive(indicator) {
  if (!process.env.PULSEDIVE_API_KEY)
    return { error: "Pulsedive API key not configured" };

  try {
    const res = await axios.post(
      "https://pulsedive.com/api/analyze.php",
      {
        indicator: indicator,
        probe: 1,
      },
      {
        headers: { "API-Key": process.env.PULSEDIVE_API_KEY },
        timeout: 10000,
      },
    );

    return res.data;
  } catch (err) {
    console.error("Pulsedive Error:", err.message);
    return { error: err.message };
  }
}

module.exports = { checkPulsedive };
