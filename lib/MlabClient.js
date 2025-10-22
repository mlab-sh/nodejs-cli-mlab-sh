class MlabClient {
  constructor({ apiKey, baseUrl = 'https://app.mlab.sh/api/v1' }) {
    this.apiKey = apiKey;
    this.baseUrl = baseUrl;
  }

  async hello() {
    return 'Hello from mlab.sh SDK!';
  }
}

export default MlabClient;