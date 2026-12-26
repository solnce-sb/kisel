export const COUNTRIES = {
  RU: 'Russia', US: 'United States', DE: 'Germany', NL: 'Netherlands', FR: 'France',
  GB: 'United Kingdom', FI: 'Finland', SE: 'Sweden', PL: 'Poland', UA: 'Ukraine',
  TR: 'Turkey', KZ: 'Kazakhstan', BY: 'Belarus', CZ: 'Czechia', AT: 'Austria',
  CH: 'Switzerland', IT: 'Italy', ES: 'Spain', PT: 'Portugal', RO: 'Romania',
  BG: 'Bulgaria', HU: 'Hungary', EE: 'Estonia', LV: 'Latvia', LT: 'Lithuania',
  SG: 'Singapore', JP: 'Japan', KR: 'South Korea', CN: 'China', HK: 'Hong Kong SAR China',
  TW: 'Taiwan', IN: 'India', ID: 'Indonesia', MY: 'Malaysia', TH: 'Thailand',
  VN: 'Vietnam', PH: 'Philippines', AU: 'Australia', NZ: 'New Zealand',
  CA: 'Canada', MX: 'Mexico', BR: 'Brazil', AR: 'Argentina', CL: 'Chile',
  ZA: 'South Africa', EG: 'Egypt', IL: 'Israel', AE: 'United Arab Emirates',
  SA: 'Saudi Arabia', IR: 'Iran', IQ: 'Iraq', AM: 'Armenia', GE: 'Georgia',
  AZ: 'Azerbaijan', MD: 'Moldova', RS: 'Serbia', HR: 'Croatia', SI: 'Slovenia',
  SK: 'Slovakia', GR: 'Greece', CY: 'Cyprus', MT: 'Malta', IS: 'Iceland',
  NO: 'Norway', DK: 'Denmark', BE: 'Belgium', IE: 'Ireland', LU: 'Luxembourg',
  MC: 'Monaco', LI: 'Liechtenstein', AD: 'Andorra', SM: 'San Marino', VA: 'Vatican City',
};

export function flag(code) {
  if (!code || code.length !== 2) return '🌐';
  const up = code.toUpperCase();
  if (!/^[A-Z]{2}$/.test(up)) return '🌐';
  const regional = c => String.fromCodePoint(0x1F1E6 + (c.charCodeAt(0) - 65));
  return regional(up[0]) + regional(up[1]);
}

export function countryName(code) {
  if (!code) return 'Unknown';
  return COUNTRIES[code.toUpperCase()] || code.toUpperCase();
}

export function publishedName(code, digits, name) {
  return `${flag(code)} ${countryName(code)} - ${name} - ${digits}`;
}
