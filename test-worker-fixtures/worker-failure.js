'use strict';

const { parentPort } = require('worker_threads');

parentPort.on('message', ({ text }) => {
  if (text === '__worker_error__') throw new Error('intentional worker error');
  if (text === '__worker_exit__') process.exit(17);
  parentPort.postMessage({ text, hits: [] });
});
