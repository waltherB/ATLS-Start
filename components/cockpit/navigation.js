"use strict";

(() => {
  const links = [...document.querySelectorAll("[data-atls-link]")];
  const sections = [...document.querySelectorAll("[data-atls-page]")];

  function navigate() {
    const requested = window.location.hash.slice(1);
    const page = links.some(link => link.dataset.atlsLink === requested) ? requested : "overview";
    for (const section of sections)
      section.hidden = section.dataset.atlsPage !== page;
    for (const link of links) {
      if (link.dataset.atlsLink === page)
        link.setAttribute("aria-current", "page");
      else
        link.removeAttribute("aria-current");
    }
  }

  window.addEventListener("hashchange", navigate);
  navigate();
})();
