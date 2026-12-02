document.addEventListener("DOMContentLoaded", function () {
  document.querySelectorAll("input.auto-submit, select.auto-submit").forEach(function (input) {
    input.addEventListener("change", function () {
      input.form.submit();
    });
  });
});
