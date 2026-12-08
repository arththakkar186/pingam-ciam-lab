/*
 * PingAM Scripted Decision Node — "Risk Check" (next-generation JavaScript scripting engine, AM 7.3+)
 *
 * Calls an external risk-scoring REST API and routes the journey by the result.
 * Outcomes (declare these on the node):  low | medium | high | error
 *
 * Bindings used (next-gen): nodeState, requestHeaders, httpClient, logger, action
 */
var RISK_API_URL = "http://risk-api:3001/v1/risk";
var RISK_API_KEY = "lab-risk-api-key"; // Lab only. In production read it from a secret store / ESV.

var OUTCOME = { LOW: "low", MEDIUM: "medium", HIGH: "high", ERROR: "error" };

function header(name) {
  var values = requestHeaders.get(name);
  return values && values.length > 0 ? String(values[0]) : "";
}

(function () {
  var username = nodeState.get("username");
  if (!username) {
    logger.error("risk-check: no username in shared state");
    action.goTo(OUTCOME.ERROR);
    return;
  }

  // Behind a proxy/LB the real client IP arrives in X-Forwarded-For (first entry).
  var clientIp = header("x-forwarded-for").split(",")[0].trim();

  var payload = {
    username: String(username),
    clientIp: clientIp,
    userAgent: header("user-agent")
  };

  try {
    var response = httpClient.send(RISK_API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-api-key": RISK_API_KEY },
      body: JSON.stringify(payload)
    }).get();

    if (response.status !== 200) {
      logger.error("risk-check: risk API returned HTTP " + response.status);
      action.goTo(OUTCOME.ERROR);
      return;
    }

    var risk = response.json();
    logger.info("risk-check: user=" + payload.username + " score=" + risk.score + " level=" + risk.level);

    // Keep the result in shared state so later nodes (e.g. Set Session Properties) can use it.
    nodeState.putShared("riskScore", risk.score);
    nodeState.putShared("riskLevel", risk.level);

    action.goTo(OUTCOME[risk.level] || OUTCOME.ERROR);
  } catch (e) {
    // Fail closed: a broken risk service must not silently let people in.
    logger.error("risk-check: call failed: " + e);
    action.goTo(OUTCOME.ERROR);
  }
})();
