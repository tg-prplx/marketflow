(() => {
  const map = window.CATEGORY_MAP;
  if (!map) return;

  function fillSubcategories(categorySelect, subcategorySelect, initialValue, includeAllOption) {
    if (!categorySelect || !subcategorySelect) return;
    const category = categorySelect.value;
    const data = map[category];

    subcategorySelect.innerHTML = '';
    const first = document.createElement('option');
    first.value = '';
    first.textContent = includeAllOption ? 'Все подкатегории' : 'Выберите подкатегорию';
    subcategorySelect.appendChild(first);

    if (!data) return;
    data.subcategories.forEach((name) => {
      const option = document.createElement('option');
      option.value = name;
      option.textContent = name;
      if (initialValue === name) option.selected = true;
      subcategorySelect.appendChild(option);
    });
  }

  const offerCategory = document.getElementById('offerCategory');
  const offerSubcategory = document.getElementById('offerSubcategory');
  if (offerCategory && offerSubcategory) {
    fillSubcategories(offerCategory, offerSubcategory, offerSubcategory.dataset.initial || '', false);
    offerCategory.addEventListener('change', () => fillSubcategories(offerCategory, offerSubcategory, '', false));
  }

  const searchCategory = document.getElementById('searchCategory');
  const searchSubcategory = document.getElementById('searchSubcategory');
  if (searchCategory && searchSubcategory) {
    fillSubcategories(searchCategory, searchSubcategory, searchSubcategory.dataset.initial || '', true);
    searchCategory.addEventListener('change', () => fillSubcategories(searchCategory, searchSubcategory, '', true));
  }
})();
