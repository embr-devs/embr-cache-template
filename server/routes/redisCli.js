const router = require('express').Router();
const { redis } = require('../cache');
const { validateCommand } = require('../redisCliCommands');

function parseCommandString(input) {
  const tokens = [];
  let current = '';
  let inQuote = false;
  let quoteChar = '';

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inQuote) {
      if (ch === quoteChar) { inQuote = false; }
      else { current += ch; }
    } else if (ch === '"' || ch === "'") {
      inQuote = true;
      quoteChar = ch;
    } else if (ch === ' ' || ch === '\t') {
      if (current) { tokens.push(current); current = ''; }
    } else {
      current += ch;
    }
  }
  if (current) tokens.push(current);
  return tokens;
}

router.post('/', async (req, res, next) => {
  try {
    const { command } = req.body;
    if (!command || typeof command !== 'string') {
      return res.status(400).json({ error: 'command string is required' });
    }

    const tokens = parseCommandString(command.trim());
    if (tokens.length === 0) {
      return res.status(400).json({ error: 'empty command' });
    }

    const args = validateCommand(tokens);
    const result = await redis.call(...args);
    res.json({ result, error: null });
  } catch (err) {
    res.json({ result: null, error: err.message });
  }
});

module.exports = router;
