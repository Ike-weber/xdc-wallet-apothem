const solc = require('solc');
const fs = require('node:fs');
const source = 'HybridAccount.sol';
const input = {
  language: 'Solidity',
  sources: { [source]: {content: fs.readFileSync(__dirname + '/../' + source, 'utf8')} },
  settings: { evmVersion: 'paris', outputSelection: {'*': {'*': ['abi','evm.bytecode.object']}} }
};
const output = JSON.parse(solc.compile(JSON.stringify(input)));
for (const error of output.errors || []) {
  console.error(error.formattedMessage);
  if (error.severity === 'error') process.exit(1);
}
console.log(JSON.stringify({version: solc.version(), ...output.contracts[source].HybridAccount}));
