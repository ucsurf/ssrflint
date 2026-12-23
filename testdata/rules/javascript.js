async function preview(targetUrl) {
  if (!/^https?:\/\//.test(targetUrl)) {  // want: SF001
    throw new Error("only http and https");
  }
  const response = await fetch(targetUrl, { redirect: "manual" });
  return response.text();
}

async function proxy(url) {
  await assertPublicUrl(url);
  return fetch(url);  // want: SF002
}

async function proxyManual(url) {
  await assertPublicUrl(url);
  return fetch(url, { redirect: "manual" });
}

async function loadOwnApi(url) {
  // a plain fetch of a relative API path
  return fetch("/api/items");
}

function checkHttps(serverURL) {
  if (serverURL.startsWith("https://")) {
    showSuccess();
  } else {
    showWarning();
  }
}

async function fetchCheckUrl(url) {
  const response = await fetch(url);
  return response.status;
}
