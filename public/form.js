(() => {
  if (document.getElementById("continue-to-host")) location.replace("/");
  const field = document.querySelector('input[name="timezone"]');
  if (field) field.value = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  document.querySelector('[data-back]')?.addEventListener('click', () => history.back());
})();
