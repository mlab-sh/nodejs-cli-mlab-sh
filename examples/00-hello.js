const { MlabClient } = require('mlab-sh');

const mlab = new MlabClient({ apiKey: 'your-api-key' });

const res = await mlab.hello();
console.log(res);