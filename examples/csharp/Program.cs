using Base64Url = System.Buffers.Text.Base64Url;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Jose;

static string Required(string name) =>
    Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value
        : throw new InvalidOperationException($"Set {name}.");

var issuer = (Environment.GetEnvironmentVariable("ID_API_URL") ?? "https://id-api.verificahub.ru").TrimEnd('/');
var hosted = (Environment.GetEnvironmentVariable("ID_WEB_URL") ?? "https://id.verificahub.ru").TrimEnd('/');
var id = Required("CLIENT_ID");
var secret = Required("CLIENT_SECRET");
var callback = Required("BASE_URL").TrimEnd('/') + "/callback";
var phone = Environment.GetEnvironmentVariable("EXPECTED_PHONE");
if (!string.IsNullOrEmpty(phone) && !Regex.IsMatch(phone, @"\A\+7[0-9]{10}\z"))
    throw new ArgumentException("Invalid EXPECTED_PHONE.");

using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
    { Timeout = TimeSpan.FromSeconds(5) };
using var jwks = JsonDocument.Parse(await http.GetStringAsync(issuer + "/.well-known/jwks.json"));
var enc = jwks.RootElement.GetProperty("keys").EnumerateArray().First(k =>
    k.TryGetProperty("use", out var use) && use.GetString() == "enc" &&
    k.GetProperty("kty").GetString() == "RSA" && k.GetProperty("alg").GetString() == "RSA-OAEP-256" &&
    !string.IsNullOrEmpty(k.GetProperty("kid").GetString()));
using var rsa = RSA.Create(new RSAParameters
{
    Modulus = Base64Url.DecodeFromChars(enc.GetProperty("n").GetString()!),
    Exponent = Base64Url.DecodeFromChars(enc.GetProperty("e").GetString()!)
});

var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
var state = Guid.NewGuid().ToString("N");
var nonce = Guid.NewGuid().ToString("N");
var claims = new Dictionary<string, object>
{
    ["iss"] = id, ["client_id"] = id, ["aud"] = issuer, ["iat"] = now, ["exp"] = now + 120,
    ["jti"] = Guid.NewGuid().ToString("N"), ["redirect_uri"] = callback, ["state"] = state, ["nonce"] = nonce
};
if (!string.IsNullOrEmpty(phone)) claims["phone"] = phone;

var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(secret), 32,
    Encoding.UTF8.GetBytes(id), "verificahub-id/authorize/v1"u8.ToArray());
var signed = JWT.Encode(claims, key, JwsAlgorithm.HS256,
    extraHeaders: new Dictionary<string, object> { ["typ"] = "oauth-authz-req+jwt" });
var request = JWT.Encode(signed, rsa, JweAlgorithm.RSA_OAEP_256, JweEncryption.A256GCM,
    extraHeaders: new Dictionary<string, object> { ["cty"] = "JWT", ["kid"] = enc.GetProperty("kid").GetString()! });

// In an application, store state, nonce and phone in the browser's server-side session before redirecting.
Console.WriteLine($"{hosted}/authorize?client_id={Uri.EscapeDataString(id)}&request={Uri.EscapeDataString(request)}");
