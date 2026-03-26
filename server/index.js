require("dotenv").config();
const express = require("express");
const axios = require("axios");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const validator = require("validator");

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());

// ====================== RATE LIMIT ======================
const limiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 10, // max 10 requests per IP per minute
  message: { error: "Too many requests, please try again later." },
});
app.use("/api/analyze", limiter);

// ====================== CONSTANTS ======================
const VT_BASE = "https://www.virustotal.com/api/v3";

// ====================== HELPER FUNCTIONS ======================

// ---- 1. AbuseIPDB ----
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
    console.error("AbuseIPDB error:", err.message);
    return { error: err.message, abuseConfidenceScore: 0 };
  }
}

// ---- 2. VirusTotal IP/File Lookup ----
async function getVTReport(type, id) {
  if (type === "ip" && !validator.isIP(id)) return { error: "Invalid IP" };
  if (type === "file" && !/^[a-fA-F0-9]{32,64}$/.test(id))
    return { error: "Invalid file hash" };

  try {
    const res = await axios.get(
      `${VT_BASE}/${type === "ip" ? "ip_addresses" : "files"}/${id}`,
      {
        headers: { "x-apikey": process.env.VT_API_KEY },
        timeout: 10000,
      },
    );

    return res.data.data.attributes;
  } catch (err) {
    console.error("VirusTotal lookup error:", err.message);
    return { error: err.message };
  }
}

// ---- 3. VirusTotal URL Analysis ----
async function analyzeVTUrl(url) {
  if (!validator.isURL(url)) return { error: "Invalid URL" };

  try {
    const form = new URLSearchParams();
    form.append("url", url);

    // Submit URL for analysis
    const submitRes = await axios.post(`${VT_BASE}/urls`, form, {
      headers: {
        "x-apikey": process.env.VT_API_KEY,
        "Content-Type": "application/x-www-form-urlencoded",
      },
      timeout: 10000,
    });

    const analysisId = submitRes.data.data.id;

    // Poll with exponential backoff (max ~30 seconds)
    let delay = 2000;
    for (let i = 0; i < 6; i++) {
      await new Promise((resolve) => setTimeout(resolve, delay));
      delay *= 2;

      const analysisRes = await axios.get(`${VT_BASE}/analyses/${analysisId}`, {
        headers: { "x-apikey": process.env.VT_API_KEY },
        timeout: 10000,
      });

      const status = analysisRes.data.data.attributes.status;
      if (status === "completed") return analysisRes.data.data.attributes;
    }

    return { error: "Analysis timeout" };
  } catch (err) {
    console.error("VirusTotal URL error:", err.message);
    return { error: err.message };
  }
}

// ---- 4. Risk Scoring ----
function calculateRiskScore(vtData, abuseData = null) {
  let vtRisk = 0;
  let abuseRisk = 0;

  // VT Risk
  if (vtData?.last_analysis_stats) {
    const stats = vtData.last_analysis_stats;
    const total = Object.values(stats).reduce((a, b) => a + b, 0) || 1;
    vtRisk = Math.round((stats.malicious / total) * 100);
  }

  // AbuseIPDB Risk
  if (abuseData?.abuseConfidenceScore !== undefined) {
    abuseRisk = abuseData.abuseConfidenceScore;
  }

  // Weighted combined score
  return Math.round(abuseRisk > 0 ? abuseRisk * 0.6 + vtRisk * 0.4 : vtRisk);
}

// ====================== MAIN ANALYZE ENDPOINT ======================
app.post("/api/analyze", async (req, res) => {
  const { input, type: forcedType } = req.body;

  if (!input) return res.status(400).json({ error: "Input is required" });

  let analysisType = forcedType;

  // Auto-detect type if not provided
  if (!analysisType) {
    const ipRegex = /^(\d{1,3}\.){3}\d{1,3}$|^[a-fA-F0-9:]+$/;
    const urlRegex = /^https?:\/\/|www\./i;
    const hashRegex = /^[a-fA-F0-9]{32,64}$/;

    if (ipRegex.test(input)) analysisType = "ip";
    else if (urlRegex.test(input)) analysisType = "url";
    else if (hashRegex.test(input)) analysisType = "file";
    else
      return res.status(400).json({
        error: "Could not detect input type. Use type: ip, url, or file",
      });
  }

  try {
    let vtResult = null;
    let abuseResult = null;
    let riskScore = 0;

    if (analysisType === "ip") {
      [vtResult, abuseResult] = await Promise.all([
        getVTReport("ip", input),
        checkAbuseIPDB(input),
      ]);
      riskScore = calculateRiskScore(vtResult, abuseResult);
    } else if (analysisType === "url") {
      vtResult = await analyzeVTUrl(input);
      riskScore = calculateRiskScore(vtResult);
    } else if (analysisType === "file") {
      vtResult = await getVTReport("file", input);
      riskScore = calculateRiskScore(vtResult);
    }

    res.json({
      success: true,
      type: analysisType,
      input: input,
      riskScore: riskScore,
      riskLevel: riskScore >= 70 ? "HIGH" : riskScore >= 40 ? "MEDIUM" : "LOW",
      vt: vtResult,
      abuseipdb: abuseResult,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    console.error("Analysis error:", err.message);
    res.status(500).json({ error: "Server error during analysis" });
  }
});

// ====================== HEALTH CHECK ======================
app.get("/api/health", (req, res) => {
  res.json({
    status: "✅ Server is running",
    apis: ["VirusTotal", "AbuseIPDB"],
  });
});

// ====================== START SERVER ======================
app.listen(PORT, () => {
  console.log(`🚀 Cyber Intel Server running on http://localhost:${PORT}`);
  console.log(`📡 Test it with: POST /api/analyze`);
});
