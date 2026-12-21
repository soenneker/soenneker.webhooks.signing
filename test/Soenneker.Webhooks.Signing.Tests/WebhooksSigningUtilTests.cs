using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Soenneker.Extensions.Arrays.Bytes;
using Soenneker.Extensions.String;
using Soenneker.Tests.HostedUnit;
using Soenneker.Webhooks.Signing.Abstract;
using System.Threading;

namespace Soenneker.Webhooks.Signing.Tests;

[ClassDataSource<Host>(Shared = SharedType.PerTestSession)]
public sealed class WebhooksSigningUtilTests : HostedUnitTest
{
    private readonly IWebhooksSigningUtil _util;

    public WebhooksSigningUtilTests(Host host) : base(host)
    {
        _util = Resolve<IWebhooksSigningUtil>(true);
    }

    [Test]
    public async ValueTask Sign_preserves_key_order_across_array_list_and_iterator_paths()
    {
        string[] secrets = new string[7];
        string[] signatures = new string[secrets.Length];
        for (int i = 0; i < secrets.Length; i++)
        {
            string key = _util.GenerateSecret();
            secrets[i] = i % 2 == 0 ? key : key.TrimEnd('=');
            signatures[i] = _util.Sign("fixture", 123L, "payload", key);
        }

        await Assert.That(_util.Sign("fixture", 123L, "payload", System.Linq.Enumerable.Select(secrets, static key => key))).IsEqualTo(string.Join(' ', signatures));
        string expected = string.Join(' ', signatures);
        await Assert.That(_util.Sign("fixture", 123L, "payload", secrets)).IsEqualTo(expected);
        await Assert.That(_util.Sign("fixture", 123L, "payload", new List<string>(secrets))).IsEqualTo(expected);
    }

    [Test]
    public async ValueTask Default(CancellationToken cancellationToken)
    {
        await Assert.That(_util).IsNotNull();
    }

    [Test]
    public async ValueTask Sign_should_match_cross_platform_hmac_vector(CancellationToken cancellationToken)
    {
        const string id = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W";
        const long timestamp = 1674087231;
        const string payload = "{\"type\":\"contact.created\",\"data\":{\"id\":\"abc\"}}";
        const string secret = "whsec_MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

        string signature = _util.Sign(id, timestamp, payload, secret);

        await Assert.That(signature).IsEqualTo("v1,l1ytmx7htbiP0EZxAAsV+JGKDDnInwvjMdEwx95QIsA=");
    }

    [Test]
    public async ValueTask Sign_should_treat_string_as_exact_utf8_bytes(CancellationToken cancellationToken)
    {
        const string id = "msg_unicode";
        const long timestamp = 1720000000;
        const string secret = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY";
        string payload = "{\"message\":\"Hello, 世界 👋\",\"padding\":\"" + new string('x', 2048) + "\"}";

        string stringSignature = _util.Sign(id, timestamp, payload, secret);
        string byteSignature = _util.Sign(id, timestamp, payload.ToBytes(), secret);

        await Assert.That(stringSignature).IsEqualTo(byteSignature);
    }

    [Test]
    public async ValueTask Sign_should_support_rotation_and_create_complete_headers(CancellationToken cancellationToken)
    {
        const string id = "msg_rotation";
        var timestamp = DateTimeOffset.FromUnixTimeSeconds(1730000000);
        string[] secrets =
        [
            "whsec_MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            "whsec_YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODg="
        ];

        WebhookSigningHeaders headers = _util.CreateHeaders(id, timestamp, "{}", secrets);
        IReadOnlyDictionary<string, string> values = headers.ToDictionary();
        string[] signatures = headers.Signature.Split(' ');

        await Assert.That(signatures.Length).IsEqualTo(2);
        await Assert.That(values[WebhooksSigningConstants.WebhookIdHeader]).IsEqualTo(id);
        await Assert.That(values[WebhooksSigningConstants.WebhookTimestampHeader]).IsEqualTo("1730000000");
        await Assert.That(values[WebhooksSigningConstants.WebhookSignatureHeader]).IsEqualTo(headers.Signature);
    }

    [Test]
    public async ValueTask GenerateSecret_should_return_a_32_byte_standard_secret(CancellationToken cancellationToken)
    {
        string secret = _util.GenerateSecret();
        byte[] bytes = secret[WebhooksSigningConstants.SecretPrefix.Length..].ToBytesFromBase64();

        await Assert.That(secret.StartsWith(WebhooksSigningConstants.SecretPrefix, StringComparison.Ordinal)).IsTrue();
        await Assert.That(bytes.Length).IsEqualTo(WebhooksSigningConstants.DefaultSecretLength);
    }

    [Test]
    public async ValueTask IsValidSecret_should_validate_canonical_standard_secrets(CancellationToken cancellationToken)
    {
        await Assert.That(_util.IsValidSecret(_util.GenerateSecret(WebhooksSigningConstants.MinimumSecretLength))).IsTrue();
        await Assert.That(_util.IsValidSecret(_util.GenerateSecret(WebhooksSigningConstants.MaximumSecretLength))).IsTrue();
        await Assert.That(_util.IsValidSecret(null)).IsFalse();
        await Assert.That(_util.IsValidSecret("")).IsFalse();
        await Assert.That(_util.IsValidSecret("not-base64")).IsFalse();
        await Assert.That(_util.IsValidSecret("whsec_not-base64")).IsFalse();
        await Assert.That(_util.IsValidSecret("whsec_" + Convert.ToBase64String(new byte[WebhooksSigningConstants.MinimumSecretLength - 1]))).IsFalse();
        await Assert.That(_util.IsValidSecret("whsec_" + Convert.ToBase64String(new byte[WebhooksSigningConstants.MaximumSecretLength + 1]))).IsFalse();
    }

    [Test]
    public async ValueTask Create_should_serialize_once_and_sign_the_returned_payload(CancellationToken cancellationToken)
    {
        const string id = "msg_object";
        const string secret = "whsec_MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        var timestamp = DateTimeOffset.FromUnixTimeSeconds(1740000000);
        var payload = new WebhookPayload
        {
            EventType = "contact.created",
            Data = new ContactPayload
            {
                Id = 42,
                DisplayName = "Jane Doe"
            }
        };

        SignedWebhook signedWebhook = _util.Create(id, timestamp, payload, secret, TestJsonContext.Get<WebhookPayload>());
        string expectedSignature = _util.Sign(id, timestamp, signedWebhook.Payload, secret);

        await Assert.That(signedWebhook.Payload.ToStr()).IsEqualTo(
            "{\"eventType\":\"contact.created\",\"data\":{\"id\":42,\"displayName\":\"Jane Doe\"}}");
        await Assert.That(signedWebhook.Headers.Signature).IsEqualTo(expectedSignature);
    }
}

public sealed class WebhookPayload
{
    public string EventType { get; set; } = "";
    public ContactPayload Data { get; set; } = new();
}

public sealed class ContactPayload
{
    public int Id { get; set; }
    public string DisplayName { get; set; } = "";
}
