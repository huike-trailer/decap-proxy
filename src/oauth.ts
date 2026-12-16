type OAuthConfig = {
  id: string;
  secret: string;
  target: {
    tokenHost: string;
    tokenPath: string;
    authorizePath: string;
  };
};

export class OAuthClient {
  private clientConfig: OAuthConfig;

  constructor(config: OAuthConfig) {
    this.clientConfig = config;
  }

  authorizeURL(options: { redirect_uri: string; scope: string; state: string }) {
    const { tokenHost, authorizePath } = this.clientConfig.target;
    const authorizationUrl = new URL(authorizePath, tokenHost);
    authorizationUrl.search = new URLSearchParams({
      response_type: 'code',
      client_id: this.clientConfig.id,
      redirect_uri: options.redirect_uri,
      scope: options.scope,
      state: options.state,
    }).toString();
    return authorizationUrl.toString();
  }

  async getToken(options: { code: string; redirect_uri: string }) {
    const { tokenHost, tokenPath } = this.clientConfig.target;
    const response = await fetch(new URL(tokenPath, tokenHost), {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        client_id: this.clientConfig.id,
        client_secret: this.clientConfig.secret,
        code: options.code,
        redirect_uri: options.redirect_uri,
        grant_type: 'authorization_code',
      }),
    });

    const json = await response.json() as { access_token?: string; error?: string; error_description?: string };
    if (!response.ok || !json.access_token) {
      throw new Error(json.error_description || json.error || `GitHub token endpoint returned HTTP ${response.status}`);
    }
    return json.access_token;
  }
}
