using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace AuthDemo
{
    class Program
    {
        // ------------------------------------------------------------
        // 1️⃣  CONFIGURATION –‑ fill these in for your target site
        // ------------------------------------------------------------
        private static readonly string BaseUrl = "https://whatever-your-auth-name-is/api/";          // scheme + host (no trailing slash)
        private static readonly string LoginEndpoint = "auth/login";                      // relative to BaseUrl
        private static readonly string ProtectedEndpoint = "auth/refresh";             // the API you want to call later

        // Credentials you are allowed to use
        private static readonly string Username = "whateveryouremailis@goobltigook.com";
        private static readonly string Password = "MyPassword";

        // Optional extra data that the login endpoint may require (e.g. MFA code)
        private static readonly Dictionary<string, string> AdditionalLoginForm = new()
        {
            {"mfaCode", "123456"}   // uncomment if needed
        };

        // Headers that the *second* request must contain (you said you already know them)
        private static readonly string HostHeader = "api.example.com";
        private static readonly string OriginHeader = "https://app.example.com";
        private static readonly string RefererHeader = "https://app.example.com/dashboard";
        private static readonly string UserAgentHeader = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0 Safari/537.36";

        // ------------------------------------------------------------
        // 2️⃣  MAIN –‑ orchestrates the flow
        // ------------------------------------------------------------
        static async Task Main(string[] args)
        {
            // Create a handler that will keep cookies for us
            var handler = new HttpClientHandler
            {
                CookieContainer = new CookieContainer(),
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                UseCookies = true,
                AllowAutoRedirect = true   // follow redirects after login if the server does that
            };

            using var client = new HttpClient(handler) { BaseAddress = new Uri(BaseUrl) };

            // OPTIONAL: set a default User‑Agent for *all* calls (helps when the server checks it)
            client.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgentHeader);

            // ------------------------------------------------------------
            // 3️⃣  LOG‑IN –‑ obtain cookie(s) + JWT
            // ------------------------------------------------------------
            var jwt = await LoginAndGetJwtJson2Async(client);
            if (string.IsNullOrEmpty(jwt))
            {
                Console.WriteLine("❌ Login failed – no JWT received.");
                return;
            }

            Console.WriteLine($"✅ Logged in – JWT: {jwt}");
            string refreshToken = null;
            //get cookie
            var cookies = handler.CookieContainer.GetCookies(new Uri(BaseUrl));
            foreach ( Cookie cookie in cookies) {  
                Console.WriteLine($"Cookie: {cookie.Name} = {cookie.Value}");
                if (cookie.Name == "refresh_token")
                {
                    Console.WriteLine($"Found refresh token cookie: {cookie.Value}");
                    // You can store this value and use it in the next request if needed
                    refreshToken = cookie.Value;    
                }
            }

            // ------------------------------------------------------------
            // 4️⃣  CALL THE PROTECTED ENDPOINT –‑ add the extra headers
            // ------------------------------------------------------------
            var protectedResponse = await CallRefreshAsync(client, refreshToken!);
            Console.WriteLine("\n--- Protected endpoint response ---");
            Console.WriteLine(protectedResponse);
        }

        // ------------------------------------------------------------
        // 5️⃣  LOGIN IMPLEMENTATION
        // ------------------------------------------------------------
        private static async Task<string?> LoginUsingFormAndGetJwtAsync(HttpClient client)
        {
            // Build the form body (application/x-www-form-urlencoded)
            var loginData = new Dictionary<string, string>
            {
                { "username", Username },
                { "password", Password }
            };

            // Merge any additional fields (MFA, captcha, etc.)
            foreach (var kv in AdditionalLoginForm)
                loginData[kv.Key] = kv.Value;

            using var content = new FormUrlEncodedContent(loginData);

            // Send POST /auth/login
            var response = await client.PostAsync(LoginEndpoint, content);
            if (!response.IsSuccessStatusCode)
            {
                Console.WriteLine($"❌ Login request failed – HTTP {(int)response.StatusCode}");
                return null;
            }

            // ---- 5a) Grab the JWT from the JSON body (most common) ----
            // Example response: { "access_token": "eyJhbGci..." }
            var body = await response.Content.ReadAsStringAsync();
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("access_token", out var tokenProp))
                {
                    return tokenProp.GetString();
                }

                // Some APIs use a different property name, e.g. "jwt", "token", etc.
                if (doc.RootElement.TryGetProperty("token", out tokenProp))
                {
                    return tokenProp.GetString();
                }
            }
            catch (JsonException)
            {
                // Body wasn't JSON – ignore, we will try header method next
            }

            // ---- 5b) If the token is sent in a response header (e.g. Authorization) ----
            // Look for a header named "Authorization" or a custom one like "X-Auth-Token"
            if (response.Headers.TryGetValues("Authorization", out var authValues))
            {
                // Header may be "Bearer <jwt>"
                var bearer = string.Join(' ', authValues);
                if (bearer.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                    return bearer.Substring("Bearer ".Length).Trim();
                return bearer.Trim(); // fallback – maybe it's raw token
            }

            // Some services put the JWT in a custom header:
            if (response.Headers.TryGetValues("X-Auth-Token", out var customValues))
                return string.Join(' ', customValues).Trim();

            // If we get here, we couldn't locate a token.
            Console.WriteLine("⚠️  Login succeeded but no JWT could be extracted.");
            return null;
        }
        private static async Task<string> CallProtectedEndpointAsync2(HttpClient client, string jwt)
        {
            // Build a request message manually so we can add the extra headers
            var request = new HttpRequestMessage(HttpMethod.Get, ProtectedEndpoint);
            // ---- 6a) Add the JWT ----
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
            // ---- 6b) Add the *extra* headers you mentioned ----
            request.Headers.Host = HostHeader;                     // overrides the default Host
            request.Headers.Add("Origin", OriginHeader);
            request.Headers.Add("Referer", RefererHeader);
            request.Headers.UserAgent.ParseAdd(UserAgentHeader);
            // If the API expects a CSRF token you can add it here, e.g.
            // request.Headers.Add("X-CSRF-Token", "<value-from-login-response>");
            // ---- 6c) Send the request ----
            var response = await client.SendAsync(request);
            var responseBody = await response.Content.ReadAsStringAsync();
            if (!response.IsSuccessStatusCode)
            {
                Console.WriteLine($"❌ Protected call failed – HTTP {(int)response.StatusCode}");
                Console.WriteLine(responseBody);
                return $"Error {(int)response.StatusCode}";
            }
            return responseBody;
        }
        private static async Task<string?> LoginWithJsonPayloadAndGetJwtJsonAsync(HttpClient client)
        {
            // OPTIONAL: set a realistic User‑Agent (some servers reject unknown agents)
            client.DefaultRequestHeaders.UserAgent.ParseAdd(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0 Safari/537.36");

            // ------------------------------------------------------------
            // 3️⃣  BUILD THE JSON payload
            // ------------------------------------------------------------
            var loginObj = new
            {
                username = Username,
                password = Password,
                rememberMe = true,               // remove if you don’t need it
                grant_type = "password",         // keep only if the API expects it
                client_id = "my-web-client",    // keep only if required
                scope = "openid profile email"
            };

            string json = JsonSerializer.Serialize(loginObj);
            var content = new StringContent(json, Encoding.UTF8, "application/json");

            // ------------------------------------------------------------
            // 4️⃣  SEND THE POST request
            // ------------------------------------------------------------
            HttpResponseMessage response = await client.PostAsync(LoginEndpoint, content);

            // ------------------------------------------------------------
            // 5️⃣  HANDLE THE RESPONSE
            // ------------------------------------------------------------
            string responseBody = await response.Content.ReadAsStringAsync();

            Console.WriteLine($"Status: {(int)response.StatusCode} {response.ReasonPhrase}");
            Console.WriteLine("Response body:");
            Console.WriteLine(responseBody);

            // If the API returns a JWT in the JSON body, you can deserialize it:
            // var token = JsonDocument.Parse(responseBody).RootElement.GetProperty("access_token").GetString();

            // ---- 5b) If the token is sent in a response header (e.g. Authorization) ----
            // Look for a header named "Authorization" or a custom one like "X-Auth-Token"
            if (response.Headers.TryGetValues("Authorization", out var authValues))
            {
                // Header may be "Bearer <jwt>"
                var bearer = string.Join(' ', authValues);
                if (bearer.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                    return bearer.Substring("Bearer ".Length).Trim();
                return bearer.Trim(); // fallback – maybe it's raw token
            }

            // Some services put the JWT in a custom header:
            if (response.Headers.TryGetValues("X-Auth-Token", out var customValues))
                return string.Join(' ', customValues).Trim();

            // If we get here, we couldn't locate a token.
            Console.WriteLine("⚠️  Login succeeded but no JWT could be extracted.");
            return null;
        }
        private static async Task<string?> LoginAndGetJwtJson2Async(HttpClient client)
        {
            // OPTIONAL: set a realistic User‑Agent (some servers reject unknown agents)
            client.DefaultRequestHeaders.UserAgent.ParseAdd(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0 Safari/537.36");

            // ------------------------------------------------------------
            // 3️⃣  BUILD THE JSON payload
            // ------------------------------------------------------------
            var loginObj = new
            {
                username = Username,
                password = Password
                //,
                //rememberMe = true,               // remove if you don’t need it
                //grant_type = "password",         // keep only if the API expects it
                //client_id = "my-web-client",    // keep only if required
                //scope = "openid profile email"
            };

            string json = JsonSerializer.Serialize(loginObj);
            using var content = new StringContent(json, Encoding.UTF8, "application/json");

            // ------------------------------------------------------------
            // 4️⃣  SEND THE POST request
            // ------------------------------------------------------------

            HttpResponseMessage response = await client.PostAsync(LoginEndpoint, content);

            //// ------------------------------------------------------------
            //// 5️⃣  HANDLE THE RESPONSE
            //// ------------------------------------------------------------
            string responseBody = await response.Content.ReadAsStringAsync();
            //// Send POST /auth/login
            ////var response = await client.PostAsync(LoginEndpoint, content);
            if (!response.IsSuccessStatusCode)
            {
                Console.WriteLine($"❌ Login request failed – HTTP {(int)response.StatusCode}");
                return null;
            }

            // ---- 5a) Grab the JWT from the JSON body (most common) ----
            // Example response: { "access_token": "eyJhbGci..." }
            var body = await response.Content.ReadAsStringAsync();
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("AccessToken", out var tokenProp))
                {
                    return tokenProp.GetString();
                }

                // Some APIs use a different property name, e.g. "jwt", "token", etc.
                if (doc.RootElement.TryGetProperty("token", out tokenProp))
                {
                    return tokenProp.GetString();
                }
            }
            catch (JsonException)
            {
                // Body wasn't JSON – ignore, we will try header method next
            }
            Console.WriteLine($"Status: {(int)response.StatusCode} {response.ReasonPhrase}");
            //Console.WriteLine("Response body:");
            ////Console.WriteLine(responseBody);

            ////If the API returns a JWT in the JSON body, you can deserialize it:
            var token = JsonDocument.Parse(body).RootElement.GetProperty("access_token").GetString();

            return token;
        }
        // ------------------------------------------------------------
        // 6️⃣  CALL THE PROTECTED ENDPOINT
        // ------------------------------------------------------------
        private static async Task<string> CallProtectedEndpointAsync(HttpClient client, string jwt)
        {
            // Build a request message manually so we can add the extra headers
            var request = new HttpRequestMessage(HttpMethod.Get, ProtectedEndpoint);

            // ---- 6a) Add the JWT ----
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);

            // ---- 6b) Add the *extra* headers you mentioned ----
            request.Headers.Host = HostHeader;                     // overrides the default Host
            request.Headers.Add("Origin", OriginHeader);
            request.Headers.Add("Referer", RefererHeader);
            request.Headers.UserAgent.ParseAdd(UserAgentHeader);

            // If the API expects a CSRF token you can add it here, e.g.
            // request.Headers.Add("X-CSRF-Token", "<value-from-login-response>");

            // ---- 6c) Send the request ----
            var response = await client.SendAsync(request);
            var responseBody = await response.Content.ReadAsStringAsync();

            if (!response.IsSuccessStatusCode)
            {
                Console.WriteLine($"❌ Protected call failed – HTTP {(int)response.StatusCode}");
                Console.WriteLine(responseBody);
                return $"Error {(int)response.StatusCode}";
            }

            return responseBody;
        }
        private static async Task<string?> CallRefreshAsync(HttpClient client, string token)
        {
            // OPTIONAL: set a realistic User‑Agent (some servers reject unknown agents)
            client.DefaultRequestHeaders.UserAgent.ParseAdd(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0 Safari/537.36");

            // ------------------------------------------------------------
            // 3️⃣  BUILD THE JSON payload
            // ------------------------------------------------------------
            var loginObj = new
            {
                refresh_token = token
            };

            string json = JsonSerializer.Serialize(loginObj);
            using var content = new StringContent(json, Encoding.UTF8, "application/json");

            // ------------------------------------------------------------
            // 4️⃣  SEND THE POST request
            // ------------------------------------------------------------

            HttpResponseMessage response = await client.PostAsync(ProtectedEndpoint, content);

           
            string responseBody = await response.Content.ReadAsStringAsync();
            //// Send POST /auth/login
            ////var response = await client.PostAsync(LoginEndpoint, content);
            if (!response.IsSuccessStatusCode)
            {
                Console.WriteLine($"❌ Login request failed – HTTP {(int)response.StatusCode}");
                return null;
            }

            // ---- 5a) Grab the JWT from the JSON body (most common) ----
            // Example response: { "access_token": "eyJhbGci..." }
            var body = await response.Content.ReadAsStringAsync();
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("AccessToken", out var tokenProp))
                {
                    return tokenProp.GetString();
                }

                // Some APIs use a different property name, e.g. "jwt", "token", etc.
                if (doc.RootElement.TryGetProperty("token", out tokenProp))
                {
                    return tokenProp.GetString();
                }
            }
            catch (JsonException)
            {
                // Body wasn't JSON – ignore, we will try header method next
            }
            Console.WriteLine($"Status: {(int)response.StatusCode} {response.ReasonPhrase}");
            //Console.WriteLine("Response body:");
            ////Console.WriteLine(responseBody);

            ////If the API returns a JWT in the JSON body, you can deserialize it:
            var jwtToken = JsonDocument.Parse(body).RootElement.GetProperty("access_token").GetString();

            return jwtToken;
        }
    }
}

/*
 * If everything is configured correctly you should see:
 * 
 * ✅ Logged in – JWT: eyJhbGci...
--- Protected endpoint response ---
{ "some": "data" }

If you hit a 401/403, double‑check:

The exact names of the JWT field in the login response.
That the Host, Origin, Referer, and User‑Agent values match what the browser sent.
Whether a CSRF token or additional cookie is required.

### TL;DR – the essential pattern ###

 * var handler = new HttpClientHandler { CookieContainer = new CookieContainer() };
using var client = new HttpClient(handler) { BaseAddress = new Uri("https://api.example.com") };

string jwt = await LoginAndGetJwtAsync(client);          // ← obtains cookie(s) + token
var request = new HttpRequestMessage(HttpMethod.Get, "/protected/resource");
request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", jwt);
request.Headers.Host = "api.example.com";
request.Headers.Add("Origin", "https://app.example.com");
request.Headers.Add("Referer", "https://app.example.com/dashboard");
request.Headers.UserAgent.ParseAdd("Mozilla/5.0 …");

var resp = await client.SendAsync(request);
Console.WriteLine(await resp.Content.ReadAsStringAsync());
 */ 