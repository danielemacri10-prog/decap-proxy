import { OAuthClient } from './oauth';

interface Env {
	GITHUB_OAUTH_ID: string;
	GITHUB_OAUTH_SECRET: string;
  GITHUB_REPO_PRIVATE?: string;
}

function randomHex(bytes: number): string {
	const buf = new Uint8Array(bytes);
	crypto.getRandomValues(buf);
	return Array.from(buf)
		.map((b) => b.toString(16).padStart(2, '0'))
		.join('');
}

const createOAuth = (env: Env) => {
	return new OAuthClient({
		id: env.GITHUB_OAUTH_ID,
		secret: env.GITHUB_OAUTH_SECRET,
		target: {
			tokenHost: 'https://github.com',
			tokenPath: '/login/oauth/access_token',
			authorizePath: '/login/oauth/authorize',
		},
	});
};

const handleAuth = async (url: URL, env: Env) => {
	const provider = url.searchParams.get('provider');
	if (provider && provider !== 'github') {
		return new Response('Invalid provider', { status: 400 });
	}

  const repoIsPrivate = env.GITHUB_REPO_PRIVATE != undefined && env.GITHUB_REPO_PRIVATE !== '0';
  const repoScope = repoIsPrivate ? 'repo,user' : 'public_repo,user';

	const oauth2 = createOAuth(env);
	const authorizationUri = oauth2.authorizeURL({
		redirect_uri: `https://${url.hostname}/callback`,
		scope: repoScope,
		state: randomHex(32), // unpredictable one-time OAuth state
	});

	return new Response(null, {
		headers: {
			location: authorizationUri,
			'set-cookie': `decap_oauth_state=${new URL(authorizationUri).searchParams.get('state')}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=300`,
		},
		status: 302,
	});
};

const callbackScriptResponse = (status: string, token: string) => {
	return new Response(
		`
<html>
<head>
  <script>
    if (window.opener) {
      const receiveMessage = (message) => {
        window.opener.postMessage(
          'authorization:github:${status}:${JSON.stringify({ token })}',
          '*'
        );
        window.removeEventListener("message", receiveMessage, false);
      };
      window.addEventListener("message", receiveMessage, false);
      window.opener.postMessage("authorizing:github", "*");
    } else {
      document.addEventListener("DOMContentLoaded", () => {
        document.body.textContent = "Access completed. Close this window and start the login from the Decap CMS panel.";
      });
    }
  </script>
  <body>
    <p>Authorizing Decap...</p>
  </body>
</head>
</html>
`,
		{ headers: { 'Content-Type': 'text/html' } }
	);
};

const handleCallback = async (url: URL, env: Env, request: Request) => {
	const provider = url.searchParams.get('provider');
	if (provider && provider !== 'github') {
		return new Response('Invalid provider', { status: 400 });
	}

	const code = url.searchParams.get('code');
	const returnedState = url.searchParams.get('state');
	const cookieHeader = request.headers.get('Cookie') ?? '';
	if (!code || !returnedState) {
		return new Response('Missing OAuth code or state', { status: 400 });
	}
	const stateCookie = cookieHeader.match(/(?:^|;\\s*)decap_oauth_state=([^;]+)/)?.[1];
	if (!stateCookie || stateCookie !== returnedState) {
		return new Response('Invalid OAuth state. Please close this window and try again.', { status: 403 });
	}

	const oauth2 = createOAuth(env);
	const accessToken = await oauth2.getToken({
		code,
		redirect_uri: `https://${url.hostname}/callback`,
	});
	const response = callbackScriptResponse('success', accessToken);
	response.headers.append('Set-Cookie', 'decap_oauth_state=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0');
	return response;
};

export default {
	async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
		const url = new URL(request.url);
    console.log(`url.pathname is ${url.pathname}`);
    if (url.pathname === '/diagnostic') {
      // Client ID is public by design; never return the OAuth client secret.
      const id = env.GITHUB_OAUTH_ID ?? '';
      return Response.json(
        {
          diagnostic: 'oauth-runtime-check-v1',
          client_id_prefix: id.slice(0, 8),
          client_id_suffix: id.slice(-4),
          client_id_length: id.length,
        },
        { headers: { 'Cache-Control': 'no-store' } }
      );
    }
		if (url.pathname === '/auth') {
			return handleAuth(url, env);
		}
		if (url.pathname === '/callback') {
			return handleCallback(url, env, request);
		}
		return new Response('Hello 👋');
	},
};
