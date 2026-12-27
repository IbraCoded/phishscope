const $ = (id) => document.getElementById(id);
let checkId = null;

async function post(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (response.status === 204) return null;
  const data = await response.json().catch(() => ({})); // a crash page isn't JSON
  if (!response.ok) {
    // Our own errors are sentences. Validation errors are lists, which mean nothing to people.
    if (typeof data.detail === "string") throw new Error(data.detail);
    throw new Error(
      response.status === 422
        ? "Paste a link and try again."
        : "Something went wrong on our side. Try again soon.",
    );
  }
  return data;
}

function show({
  level = 0,
  headline,
  host = "",
  leads_to = null,
  reasons = [],
  advice = "",
}) {
  $("result").hidden = false;
  $("result").dataset.level = level;
  // textContent, never innerHTML: these words come from sites run by criminals.
  $("headline").textContent = headline;
  $("host").textContent = leads_to
    ? `Checked ${host}. The link leads to ${leads_to}.`
    : host && `Checked ${host}`;
  $("reasons").replaceChildren(
    ...reasons.map((reason) => {
      const item = document.createElement("li");
      item.textContent = reason;
      return item;
    }),
  );
  $("advice").textContent = advice;
  $("feedback").hidden = checkId === null;
}

$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  checkId = null;
  $("go").disabled = true;
  $("go").textContent = "Checking…";
  try {
    const verdict = await post("/api/check", { text: $("text").value });
    checkId = verdict.check_id;
    show(verdict);
  } catch (error) {
    const offline = error instanceof TypeError;
    show({
      headline: offline
        ? "We couldn't reach PhishScope. Check your connection."
        : error.message,
    });
  } finally {
    $("go").disabled = false;
    $("go").textContent = "Check it";
  }
});

$("feedback").addEventListener("click", async (event) => {
  if (!event.target.dataset.right || !checkId) return;
  const answer = {
    check_id: checkId,
    was_right: event.target.dataset.right === "true",
  };
  checkId = null;
  $("feedback").hidden = true;
  await post("/api/feedback", answer).catch(() => {});
});
