// src/proxyCheck.js
import { parseLink } from './v2keylib.js';
import { Tunnel } from './tunnel.js';
import { VLESS_CONFIG } from './x.js';

const TARGETS = [
  'https://vk.ru',
  'https://ya.ru',
  'https://max.ru',
];

/**
 * Проверяет, работает ли VLESS-конфиг как промежуточный прокси.
 * Возвращает true, если хотя бы один из TARGETS доступен через него.
 */
export async function checkVlessProxy() {
  if (!VLESS_CONFIG || !VLESS_CONFIG.startsWith('vless://')) {
    return false;
  }

  let tunnel = null;
  try {
    // Парсим VLESS-ссылку в объект Node, который ожидает Tunnel.open
    const node = parseLink(VLESS_CONFIG);
    // Запускаем Xray с этим узлом (аналогично тому, как это делается для обычных проверок)
    tunnel = await Tunnel.open(node, /* xray */ global.__xrayInstance || await getXrayInstance());

    // Проверяем доступность целевых URL через SOCKS-прокси
    for (const url of TARGETS) {
      const latency = await tunnel.latency(url, 1_000_000, 10_000);
      if (latency != null) {
        return true; // хотя бы один сервис доступен
      }
    }
    return false;
  } catch (e) {
    console.error('VLESS proxy check failed:', e.message);
    return false;
  } finally {
    if (tunnel) tunnel.close();
  }
}

/**
 * Вспомогательная функция для получения экземпляра Xray.
 * В pipeline.js Xray уже создаётся и передаётся в Tunnel.open,
 * поэтому здесь можно использовать глобальную ссылку или переиспользовать существующий объект.
 */
async function getXrayInstance() {
  // В реальном коде лучше передавать xray-объект из pipeline.js,
  // но для простоты можно создать его здесь.
  const { Xray } = await import('./tunnel.js');
  return await Xray.ensure();
}
