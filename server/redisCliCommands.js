const ARITY = { PING: [0, 1], ECHO: [1, 1], GET: [1, 1], EXISTS: [1, 1],
  TYPE: [1, 1], TTL: [1, 1], PTTL: [1, 1], STRLEN: [1, 1], INFO: [0, 0] };

function validateCommand(tokens) {
  const cmd = tokens[0].toUpperCase();
  if (cmd === 'SCAN') {
    if (!/^\d+$/.test(tokens[1] || '')) throw new Error('SCAN requires a numeric cursor.');
    let match;
    let count = 100;
    const seen = new Set();
    for (let i = 2; i < tokens.length; i += 2) {
      const option = tokens[i].toUpperCase();
      const value = tokens[i + 1];
      if (!value || seen.has(option) || !['MATCH', 'COUNT'].includes(option)) throw new Error('SCAN accepts MATCH and COUNT only.');
      seen.add(option);
      if (option === 'MATCH') match = value;
      else {
        if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 100) throw new Error('SCAN COUNT must be between 1 and 100.');
        count = Number(value);
      }
    }
    return ['SCAN', tokens[1], ...(match ? ['MATCH', match] : []), 'COUNT', String(count)];
  }
  const range = Object.hasOwn(ARITY, cmd) && ARITY[cmd];
  if (!range) throw new Error(`Command '${cmd}' is not allowed.`);
  if (tokens.length - 1 < range[0] || tokens.length - 1 > range[1]) throw new Error('Invalid command arguments.');
  return [cmd, ...tokens.slice(1)];
}

module.exports = { validateCommand };
