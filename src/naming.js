// Очистка имён нод: оставляем только флаг и название страны.
// Учитываем русские, английские названия, ISO-коды и эмодзи-флаги.

export const COUNTRIES = [
  { iso: 'RU', ru: 'Россия', en: 'Russia', aliases: ['рф', 'russian federation', 'russia', 'россия', 'russia'] },
  { iso: 'US', ru: 'США', en: 'United States', aliases: ['usa', 'us', 'america', 'сша', 'америка', 'united states'] },
  { iso: 'DE', ru: 'Германия', en: 'Germany', aliases: ['germany', 'deutschland', 'германия', 'de'] },
  { iso: 'NL', ru: 'Нидерланды', en: 'Netherlands', aliases: ['holland', 'netherlands', 'нидерланды', 'голландия', 'nl'] },
  { iso: 'FR', ru: 'Франция', en: 'France', aliases: ['france', 'франция', 'fr'] },
  { iso: 'GB', ru: 'Великобритания', en: 'United Kingdom', aliases: ['uk', 'gb', 'britain', 'england', 'great britain', 'великобритания', 'англия'] },
  { iso: 'FI', ru: 'Финляндия', en: 'Finland', aliases: ['finland', 'финляндия', 'fi'] },
  { iso: 'SE', ru: 'Швеция', en: 'Sweden', aliases: ['sweden', 'швеция', 'se'] },
  { iso: 'NO', ru: 'Норвегия', en: 'Norway', aliases: ['norway', 'норвегия', 'no'] },
  { iso: 'DK', ru: 'Дания', en: 'Denmark', aliases: ['denmark', 'дания', 'dk'] },
  { iso: 'PL', ru: 'Польша', en: 'Poland', aliases: ['poland', 'польша', 'pl'] },
  { iso: 'UA', ru: 'Украина', en: 'Ukraine', aliases: ['ukraine', 'украина', 'ua'] },
  { iso: 'BY', ru: 'Беларусь', en: 'Belarus', aliases: ['belarus', 'беларусь', 'белоруссия', 'by'] },
  { iso: 'KZ', ru: 'Казахстан', en: 'Kazakhstan', aliases: ['kazakhstan', 'казахстан', 'kz'] },
  { iso: 'TR', ru: 'Турция', en: 'Turkey', aliases: ['turkey', 'türkiye', 'турция', 'tr'] },
  { iso: 'IT', ru: 'Италия', en: 'Italy', aliases: ['italy', 'италия', 'it'] },
  { iso: 'ES', ru: 'Испания', en: 'Spain', aliases: ['spain', 'испания', 'es'] },
  { iso: 'PT', ru: 'Португалия', en: 'Portugal', aliases: ['portugal', 'португалия', 'pt'] },
  { iso: 'CH', ru: 'Швейцария', en: 'Switzerland', aliases: ['switzerland', 'schweiz', 'швейцария', 'ch'] },
  { iso: 'AT', ru: 'Австрия', en: 'Austria', aliases: ['austria', 'австрия', 'at'] },
  { iso: 'BE', ru: 'Бельгия', en: 'Belgium', aliases: ['belgium', 'бельгия', 'be'] },
  { iso: 'IE', ru: 'Ирландия', en: 'Ireland', aliases: ['ireland', 'ирландия', 'ie'] },
  { iso: 'IS', ru: 'Исландия', en: 'Iceland', aliases: ['iceland', 'исландия', 'is'] },
  { iso: 'CZ', ru: 'Чехия', en: 'Czechia', aliases: ['czechia', 'czech republic', 'чехия', 'cz'] },
  { iso: 'SK', ru: 'Словакия', en: 'Slovakia', aliases: ['slovakia', 'словакия', 'sk'] },
  { iso: 'HU', ru: 'Венгрия', en: 'Hungary', aliases: ['hungary', 'венгрия', 'hu'] },
  { iso: 'RO', ru: 'Румыния', en: 'Romania', aliases: ['romania', 'румыния', 'ro'] },
  { iso: 'BG', ru: 'Болгария', en: 'Bulgaria', aliases: ['bulgaria', 'болгария', 'bg'] },
  { iso: 'RS', ru: 'Сербия', en: 'Serbia', aliases: ['serbia', 'сербия', 'rs'] },
  { iso: 'HR', ru: 'Хорватия', en: 'Croatia', aliases: ['croatia', 'хорватия', 'hr'] },
  { iso: 'SI', ru: 'Словения', en: 'Slovenia', aliases: ['slovenia', 'словения', 'si'] },
  { iso: 'GR', ru: 'Греция', en: 'Greece', aliases: ['greece', 'греция', 'gr'] },
  { iso: 'CY', ru: 'Кипр', en: 'Cyprus', aliases: ['cyprus', 'кипр', 'cy'] },
  { iso: 'MT', ru: 'Мальта', en: 'Malta', aliases: ['malta', 'мальта', 'mt'] },
  { iso: 'EE', ru: 'Эстония', en: 'Estonia', aliases: ['estonia', 'эстония', 'ee'] },
  { iso: 'LV', ru: 'Латвия', en: 'Latvia', aliases: ['latvia', 'латвия', 'lv'] },
  { iso: 'LT', ru: 'Литва', en: 'Lithuania', aliases: ['lithuania', 'литва', 'lt'] },
  { iso: 'MD', ru: 'Молдова', en: 'Moldova', aliases: ['moldova', 'молдова', 'md'] },
  { iso: 'GE', ru: 'Грузия', en: 'Georgia', aliases: ['georgia', 'грузия', 'ge'] },
  { iso: 'AM', ru: 'Армения', en: 'Armenia', aliases: ['armenia', 'армения', 'am'] },
  { iso: 'AZ', ru: 'Азербайджан', en: 'Azerbaijan', aliases: ['azerbaijan', 'азербайджан', 'az'] },
  { iso: 'UZ', ru: 'Узбекистан', en: 'Uzbekistan', aliases: ['uzbekistan', 'узбекистан', 'uz'] },
  { iso: 'KG', ru: 'Киргизия', en: 'Kyrgyzstan', aliases: ['kyrgyzstan', 'киргизия', 'kg'] },
  { iso: 'TJ', ru: 'Таджикистан', en: 'Tajikistan', aliases: ['tajikistan', 'таджикистан', 'tj'] },
  { iso: 'CN', ru: 'Китай', en: 'China', aliases: ['china', 'китай', 'cn'] },
  { iso: 'HK', ru: 'Гонконг', en: 'Hong Kong', aliases: ['hong kong', 'hongkong', 'гонконг', 'hk'] },
  { iso: 'TW', ru: 'Тайвань', en: 'Taiwan', aliases: ['taiwan', 'тайвань', 'tw'] },
  { iso: 'JP', ru: 'Япония', en: 'Japan', aliases: ['japan', 'япония', 'jp'] },
  { iso: 'KR', ru: 'Корея', en: 'South Korea', aliases: ['south korea', 'korea', 'корея', 'kr'] },
  { iso: 'SG', ru: 'Сингапур', en: 'Singapore', aliases: ['singapore', 'сингапур', 'sg'] },
  { iso: 'MY', ru: 'Малайзия', en: 'Malaysia', aliases: ['malaysia', 'малайзия', 'my'] },
  { iso: 'TH', ru: 'Таиланд', en: 'Thailand', aliases: ['thailand', 'таиланд', 'th'] },
  { iso: 'VN', ru: 'Вьетнам', en: 'Vietnam', aliases: ['vietnam', 'вьетнам', 'vn'] },
  { iso: 'PH', ru: 'Филиппины', en: 'Philippines', aliases: ['philippines', 'филиппины', 'ph'] },
  { iso: 'ID', ru: 'Индонезия', en: 'Indonesia', aliases: ['indonesia', 'индонезия', 'id'] },
  { iso: 'IN', ru: 'Индия', en: 'India', aliases: ['india', 'индия', 'in'] },
  { iso: 'AE', ru: 'ОАЭ', en: 'United Arab Emirates', aliases: ['uae', 'emirates', 'оаэ', 'ae'] },
  { iso: 'SA', ru: 'Саудовская Аравия', en: 'Saudi Arabia', aliases: ['saudi arabia', 'саудовская аравия', 'sa'] },
  { iso: 'IL', ru: 'Израиль', en: 'Israel', aliases: ['israel', 'израиль', 'il'] },
  { iso: 'IR', ru: 'Иран', en: 'Iran', aliases: ['iran', 'иран', 'ir'] },
  { iso: 'IQ', ru: 'Ирак', en: 'Iraq', aliases: ['iraq', 'ирак', 'iq'] },
  { iso: 'EG', ru: 'Египет', en: 'Egypt', aliases: ['egypt', 'египет', 'eg'] },
  { iso: 'ZA', ru: 'ЮАР', en: 'South Africa', aliases: ['south africa', 'юар', 'za'] },
  { iso: 'AU', ru: 'Австралия', en: 'Australia', aliases: ['australia', 'австралия', 'au'] },
  { iso: 'NZ', ru: 'Новая Зеландия', en: 'New Zealand', aliases: ['new zealand', 'новая зеландия', 'nz'] },
  { iso: 'CA', ru: 'Канада', en: 'Canada', aliases: ['canada', 'канада', 'ca'] },
  { iso: 'MX', ru: 'Мексика', en: 'Mexico', aliases: ['mexico', 'мексика', 'mx'] },
  { iso: 'BR', ru: 'Бразилия', en: 'Brazil', aliases: ['brazil', 'бразилия', 'br'] },
  { iso: 'AR', ru: 'Аргентина', en: 'Argentina', aliases: ['argentina', 'аргентина', 'ar'] },
  { iso: 'CL', ru: 'Чили', en: 'Chile', aliases: ['chile', 'чили', 'cl'] },
  { iso: 'PE', ru: 'Перу', en: 'Peru', aliases: ['peru', 'перу', 'pe'] },
  { iso: 'CO', ru: 'Колумбия', en: 'Colombia', aliases: ['colombia', 'колумбия', 'co'] },
  { iso: 'VE', ru: 'Венесуэла', en: 'Venezuela', aliases: ['venezuela', 'венесуэла', 've'] },
  { iso: 'CU', ru: 'Куба', en: 'Cuba', aliases: ['cuba', 'куба', 'cu'] },
  { iso: 'LU', ru: 'Люксембург', en: 'Luxembourg', aliases: ['luxembourg', 'люксембург', 'lu'] },
  { iso: 'MC', ru: 'Монако', en: 'Monaco', aliases: ['monaco', 'монако', 'mc'] },
  { iso: 'AD', ru: 'Андорра', en: 'Andorra', aliases: ['andorra', 'андорра', 'ad'] },
  { iso: 'SM', ru: 'Сан-Марино', en: 'San Marino', aliases: ['san marino', 'сан-марино', 'sm'] },
  { iso: 'VA', ru: 'Ватикан', en: 'Vatican', aliases: ['vatican', 'ватикан', 'va'] },
  { iso: 'LI', ru: 'Лихтенштейн', en: 'Liechtenstein', aliases: ['liechtenstein', 'лихтенштейн', 'li'] },
  { iso: 'BA', ru: 'Босния', en: 'Bosnia', aliases: ['bosnia', 'босния', 'ba'] },
  { iso: 'ME', ru: 'Черногория', en: 'Montenegro', aliases: ['montenegro', 'черногория', 'me'] },
  { iso: 'MK', ru: 'Македония', en: 'Macedonia', aliases: ['macedonia', 'македония', 'mk'] },
  { iso: 'AL', ru: 'Албания', en: 'Albania', aliases: ['albania', 'албания', 'al'] },
  { iso: 'XK', ru: 'Косово', en: 'Kosovo', aliases: ['kosovo', 'косово', 'xk'] },
  { iso: 'MN', ru: 'Монголия', en: 'Mongolia', aliases: ['mongolia', 'монголия', 'mn'] },
  { iso: 'BD', ru: 'Бангладеш', en: 'Bangladesh', aliases: ['bangladesh', 'бангладеш', 'bd'] },
  { iso: 'PK', ru: 'Пакистан', en: 'Pakistan', aliases: ['pakistan', 'пакистан', 'pk'] },
  { iso: 'LK', ru: 'Шри-Ланка', en: 'Sri Lanka', aliases: ['sri lanka', 'шри-ланка', 'lk'] },
  { iso: 'NP', ru: 'Непал', en: 'Nepal', aliases: ['nepal', 'непал', 'np'] },
  { iso: 'KH', ru: 'Камбоджа', en: 'Cambodia', aliases: ['cambodia', 'камбоджа', 'kh'] },
  { iso: 'LA', ru: 'Лаос', en: 'Laos', aliases: ['laos', 'лаос', 'la'] },
  { iso: 'MM', ru: 'Мьянма', en: 'Myanmar', aliases: ['myanmar', 'мьянма', 'mm'] },
  { iso: 'NG', ru: 'Нигерия', en: 'Nigeria', aliases: ['nigeria', 'нигерия', 'ng'] },
  { iso: 'KE', ru: 'Кения', en: 'Kenya', aliases: ['kenya', 'кения', 'ke'] },
  { iso: 'GH', ru: 'Гана', en: 'Ghana', aliases: ['ghana', 'гана', 'gh'] },
  { iso: 'MA', ru: 'Марокко', en: 'Morocco', aliases: ['morocco', 'марокко', 'ma'] },
  { iso: 'TN', ru: 'Тунис', en: 'Tunisia', aliases: ['tunisia', 'тунис', 'tn'] },
  { iso: 'DZ', ru: 'Алжир', en: 'Algeria', aliases: ['algeria', 'алжир', 'dz'] },
  { iso: 'ET', ru: 'Эфиопия', en: 'Ethiopia', aliases: ['ethiopia', 'эфиопия', 'et'] },
  { iso: 'TZ', ru: 'Танзания', en: 'Tanzania', aliases: ['tanzania', 'танзания', 'tz'] },
  { iso: 'UG', ru: 'Уганда', en: 'Uganda', aliases: ['uganda', 'уганда', 'ug'] },
  { iso: 'RW', ru: 'Руанда', en: 'Rwanda', aliases: ['rwanda', 'руанда', 'rw'] },
  { iso: 'SN', ru: 'Сенегал', en: 'Senegal', aliases: ['senegal', 'сенегал', 'sn'] },
  { iso: 'ML', ru: 'Мали', en: 'Mali', aliases: ['mali', 'мали', 'ml'] },
  { iso: 'CI', ru: 'Кот-д\'Ивуар', en: 'Ivory Coast', aliases: ['ivory coast', 'кот-д\'ивуар', 'ci'] },
  { iso: 'CM', ru: 'Камерун', en: 'Cameroon', aliases: ['cameroon', 'камерун', 'cm'] },
  { iso: 'AO', ru: 'Ангола', en: 'Angola', aliases: ['angola', 'ангола', 'ao'] },
  { iso: 'MZ', ru: 'Мозамбик', en: 'Mozambique', aliases: ['mozambique', 'мозамбик', 'mz'] },
  { iso: 'ZW', ru: 'Зимбабве', en: 'Zimbabwe', aliases: ['zimbabwe', 'зимбабве', 'zw'] },
  { iso: 'ZM', ru: 'Замбия', en: 'Zambia', aliases: ['zambia', 'замбия', 'zm'] },
  { iso: 'BW', ru: 'Ботсвана', en: 'Botswana', aliases: ['botswana', 'ботсвана', 'bw'] },
  { iso: 'NA', ru: 'Намибия', en: 'Namibia', aliases: ['namibia', 'намибия', 'na'] },
  { iso: 'MU', ru: 'Маврикий', en: 'Mauritius', aliases: ['mauritius', 'маврикий', 'mu'] },
  { iso: 'MG', ru: 'Мадагаскар', en: 'Madagascar', aliases: ['madagascar', 'мадагаскар', 'mg'] },
  { iso: 'QA', ru: 'Катар', en: 'Qatar', aliases: ['qatar', 'катар', 'qa'] },
  { iso: 'KW', ru: 'Кувейт', en: 'Kuwait', aliases: ['kuwait', 'кувейт', 'kw'] },
  { iso: 'BH', ru: 'Бахрейн', en: 'Bahrain', aliases: ['bahrain', 'бахрейн', 'bh'] },
  { iso: 'OM', ru: 'Оман', en: 'Oman', aliases: ['oman', 'оман', 'om'] },
  { iso: 'JO', ru: 'Иордания', en: 'Jordan', aliases: ['jordan', 'иордания', 'jo'] },
  { iso: 'LB', ru: 'Ливан', en: 'Lebanon', aliases: ['lebanon', 'ливан', 'lb'] },
  { iso: 'SY', ru: 'Сирия', en: 'Syria', aliases: ['syria', 'сирия', 'sy'] },
  { iso: 'YE', ru: 'Йемен', en: 'Yemen', aliases: ['yemen', 'йемен', 'ye'] },
  { iso: 'AF', ru: 'Афганистан', en: 'Afghanistan', aliases: ['afghanistan', 'афганистан', 'af'] },
  { iso: 'TM', ru: 'Туркменистан', en: 'Turkmenistan', aliases: ['turkmenistan', 'туркменистан', 'tm'] },
];

const LOOKUP = new Map();
for (const c of COUNTRIES) {
  LOOKUP.set(c.iso.toLowerCase(), c);
  LOOKUP.set(c.ru.toLowerCase(), c);
  LOOKUP.set(c.en.toLowerCase(), c);
  for (const a of c.aliases) LOOKUP.set(a.toLowerCase(), c);
}

const FLAG_TO_ISO = new Map();
for (const c of COUNTRIES) {
  const regional = ch => String.fromCodePoint(0x1F1E6 + (ch.charCodeAt(0) - 65));
  const flag = regional(c.iso[0]) + regional(c.iso[1]);
  FLAG_TO_ISO.set(flag, c.iso);
}

function findCountry(text) {
  if (!text) return null;
  const lower = text.toLowerCase();

  for (const [flag, iso] of FLAG_TO_ISO) {
    if (lower.includes(flag)) return LOOKUP.get(iso.toLowerCase());
  }

  const words = lower.split(/[^a-zа-яё0-9']+/i).filter(Boolean);
  for (const w of words) {
    const c = LOOKUP.get(w);
    if (c) return c;
  }

  for (const c of COUNTRIES) {
    if (lower.includes(c.ru.toLowerCase())) return c;
    if (lower.includes(c.en.toLowerCase())) return c;
  }

  return null;
}

export function cleanLabel(raw, fallbackIso = null, suffix = '') {
  const original = String(raw || '').trim();

  let country = findCountry(original);

  if (!country && fallbackIso) {
    const iso = String(fallbackIso).toUpperCase();
    if (/^[A-Z]{2}$/.test(iso) && iso !== 'XX' && iso !== 'T1') {
      country = LOOKUP.get(iso.toLowerCase()) || null;
    }
  }

  const namePart = country
    ? countryFlag(country.iso) + ' ' + country.ru
    : '🌐 Unknown';

  return suffix ? namePart + ' ' + suffix : namePart;
}

export function countryFlag(iso) {
  if (!iso || iso.length !== 2) return '🌐';
  const regional = c => String.fromCodePoint(0x1F1E6 + (c.charCodeAt(0) - 65));
  const up = iso.toUpperCase();
  return regional(up[0]) + regional(up[1]);
}
