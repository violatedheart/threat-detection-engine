"use strict";

document.getElementById("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const button = form.querySelector("button");
  const error = document.getElementById("login-error");
  button.disabled = true;
  error.hidden = true;
  try {
    const result = await fetch("/api/login", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(Object.fromEntries(new FormData(form))),
    });
    form.elements.password.value = "";
    if (result.ok) location.replace("/" + location.hash);
    else {
      const body = await result.json();
      throw new Error(body.detail || "Sign-in failed.");
    }
  } catch (problem) {
    error.textContent = problem.message;
    error.hidden = false;
  } finally {
    button.disabled = false;
  }
});
