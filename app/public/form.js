(() => {
  if (document.getElementById("continue-to-host")) location.replace("/");
  const field = document.querySelector('select[name="timezone"]');
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (field && [...field.options].some(o => o.value === zone)) field.value = zone;
  document.querySelector('[data-back]')?.addEventListener('click', () => history.back());
})();
