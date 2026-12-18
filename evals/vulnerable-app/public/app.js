/*
 * ###########################################################################
 * ###########################################################################
 * ##                                                                       ##
 * ##   !!!!!  DANGER  -  DELIBERATELY VULNERABLE CODE  -  DANGER  !!!!!    ##
 * ##                                                                       ##
 * ##   Frontend of the unbreach-my-web eval app. It is insecure ON         ##
 * ##   PURPOSE. DO NOT SERVE IT, DO NOT DEPLOY IT, DO NOT COPY CODE FROM   ##
 * ##   IT. The "secret key" below is FAKE.                                 ##
 * ##                                                                       ##
 * ###########################################################################
 * ###########################################################################
 */
console.error("DANGER: unbreach-my-web eval app. Deliberately vulnerable. Never deploy it.");

// EVAL-18: private key exposed in the client.
const PAYMENTS_SECRET_KEY = "ubmwEvalQ9x7Lk2Vt8Rz4Np6Hs1Wd3Fy5Gc0Jb";

async function loadProfile() {
  const res = await fetch("/api/profile?name=" + location.hash.slice(1));
  const html = await res.text();
  // EVAL-19: XSS through innerHTML with user data
  document.getElementById("profile").innerHTML = html;
}

async function pay(amount) {
  return fetch("https://api.payments.example/charge", {
    method: "POST",
    headers: { Authorization: "Bearer " + PAYMENTS_SECRET_KEY },
    body: JSON.stringify({ amount }),
  });
}
