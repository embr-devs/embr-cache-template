async function* scanKeys(redis, pattern) {
  let cursor = '0';
  do {
    const [next, keys] = await redis.scan(cursor, 'MATCH', pattern, 'COUNT', 100);
    cursor = next;
    yield keys;
  } while (cursor !== '0');
}

module.exports = { scanKeys };
