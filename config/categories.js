const CATEGORY_MAP = {
  electronics: {
    label: 'Электроника',
    subcategories: ['Смартфоны', 'Ноутбуки', 'Аксессуары', 'Аудио', 'ТВ и видео'],
  },
  transport: {
    label: 'Транспорт',
    subcategories: ['Легковые авто', 'Мото', 'Запчасти', 'Коммерческий транспорт', 'Велосипеды'],
  },
  property: {
    label: 'Недвижимость',
    subcategories: ['Квартиры', 'Дома', 'Коммерция', 'Земельные участки', 'Аренда'],
  },
  jobs: {
    label: 'Работа',
    subcategories: ['IT', 'Продажи', 'Логистика', 'Строительство', 'Удаленная работа'],
  },
  services: {
    label: 'Услуги',
    subcategories: ['Ремонт', 'Красота', 'Обучение', 'Доставка', 'Юридические услуги'],
  },
  home: {
    label: 'Дом и сад',
    subcategories: ['Мебель', 'Техника', 'Декор', 'Инструменты', 'Растения'],
  },
  fashion: {
    label: 'Мода',
    subcategories: ['Одежда', 'Обувь', 'Украшения', 'Сумки', 'Детская одежда'],
  },
  hobbies: {
    label: 'Хобби и спорт',
    subcategories: ['Спорттовары', 'Игры', 'Музыка', 'Книги', 'Туризм'],
  },
};

function getCategoryOptions() {
  return Object.entries(CATEGORY_MAP).map(([value, data]) => ({
    value,
    label: data.label,
    subcategories: data.subcategories,
  }));
}

function isValidCategory(category, subcategory) {
  const data = CATEGORY_MAP[category];
  if (!data) return false;
  if (!subcategory) return false;
  return data.subcategories.includes(subcategory);
}

module.exports = { CATEGORY_MAP, getCategoryOptions, isValidCategory };
