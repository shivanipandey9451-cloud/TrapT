// static/script.js — simple focus helper & console hint
document.addEventListener('DOMContentLoaded', function () {
  // autofocus first input
  const input = document.querySelector('input[autofocus], input[type="email"], input[type="text"]');
  if (input) input.focus();
  console.log("TrustTrap UI ready");
});
