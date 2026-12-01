document.addEventListener("DOMContentLoaded", function () {
  var select = document.getElementById("id_category");
  var box = document.getElementById("field-other_category");
  if (!select || !box) return;

  function update() {
    var isOther = select.value === "OTHER";
    box.hidden = !isOther;
    if (!isOther) document.getElementById("id_other_category").value = "";
  }

  select.addEventListener("change", update);
  update();
});
