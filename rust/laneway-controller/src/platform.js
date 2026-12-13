for (const button of document.querySelectorAll(".copy")) {
  if (!navigator.clipboard) continue;
  button.hidden = false;
  button.addEventListener("click", async () => {
    const field = button.previousElementSibling;
    try {
      await navigator.clipboard.writeText(field.href || field.value);
      button.textContent = "Copied";
    } catch {
      if (field.select) field.select();
      button.textContent = "Copy manually";
    }
    setTimeout(() => { button.textContent = "Copy"; }, 2000);
  });
}

const intake = document.querySelector("#intake");
if (intake && intake.showModal) {
  const add = document.querySelector("#add");
  const cancel = document.querySelector("#cancel");
  const slug = intake.querySelector("[name=slug]");
  intake.close();
  add.hidden = cancel.hidden = false;
  add.addEventListener("click", () => {
    intake.showModal();
    slug.focus();
  });
  cancel.addEventListener("click", () => intake.close());
  slug.addEventListener("input", () => {
    const reserved = ["admin", "api", "www", "platform"].includes(slug.value);
    slug.setCustomValidity(reserved ? "This name is reserved." : "");
  });
}

const search = document.querySelector("input[type=search]");
if (search) {
  const entries = [...document.querySelectorAll(".entry")];
  const filters = document.querySelector(".filters");
  const empty = document.querySelector("#no-results");
  let group = "all";

  function filter() {
    const term = search.value.trim().toLowerCase();
    for (const entry of entries) {
      entry.hidden = (group !== "all" && entry.dataset.group !== group)
        || !entry.dataset.host.includes(term);
    }
    empty.hidden = !entries.length || entries.some(entry => !entry.hidden);
  }

  for (const tab of filters.children) {
    const count = entries.filter(entry =>
      tab.dataset.filter === "all" || entry.dataset.group === tab.dataset.filter
    ).length;
    const badge = document.createElement("span");
    badge.textContent = count;
    tab.append(badge);
    tab.addEventListener("click", () => {
      group = tab.dataset.filter;
      for (const item of filters.children) item.setAttribute("aria-pressed", item === tab);
      filter();
    });
  }
  search.addEventListener("input", filter);
  empty.querySelector("button").addEventListener("click", () => {
    search.value = "";
    filters.firstElementChild.click();
    search.focus();
  });
  if (entries.length) filters.hidden = search.parentElement.hidden = false;
  filter();
}
