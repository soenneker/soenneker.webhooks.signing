using System.Text.Json.Serialization.Metadata;
using System;
using System.Buffers;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using Soenneker.Enums.JsonOptions;
using Soenneker.Extensions.String;
using Soenneker.Utils.Json;
using Soenneker.Utils.PooledStringBuilders;
using Soenneker.Webhooks.Signing.Abstract;

namespace Soenneker.Webhooks.Signing;

/// <inheritdoc cref="IWebhooksSigningUtil"/>
public sealed class WebhooksSigningUtil : IWebhooksSigningUtil
{
    public string GenerateSecret(int length = WebhooksSigningConstants.DefaultSecretLength)
    {
        if (length is < WebhooksSigningConstants.MinimumSecretLength or > WebhooksSigningConstants.MaximumSecretLength)
            throw new ArgumentOutOfRangeException(nameof(length), length,
                $"Secret length must be between {WebhooksSigningConstants.MinimumSecretLength} and {WebhooksSigningConstants.MaximumSecretLength} bytes.");

        Span<byte> secret = stackalloc byte[length];

        try
        {
            RandomNumberGenerator.Fill(secret);
            Span<char> text = stackalloc char[WebhooksSigningConstants.SecretPrefix.Length + Base64.GetMaxEncodedToUtf8Length(length)];
            try
            {
                Encode(WebhooksSigningConstants.SecretPrefix, secret, text);
                return new string(text);
            }
            finally
            {
                text.Clear();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    public bool IsValidSecret(string? secret)
    {
        if (secret is null || !secret.StartsWith(WebhooksSigningConstants.SecretPrefix, StringComparison.Ordinal))
            return false;

        Span<byte> key = stackalloc byte[WebhooksSigningConstants.MaximumSecretLength];
        try
        {
            return Convert.TryFromBase64Chars(secret.AsSpan(WebhooksSigningConstants.SecretPrefix.Length), key, out int length) &&
                   length >= WebhooksSigningConstants.MinimumSecretLength;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public string Sign(string webhookId, DateTimeOffset timestamp, string payload, string secret)
    {
        return Sign(webhookId, timestamp.ToUnixTimeSeconds(), payload, secret);
    }

    public string Sign(string webhookId, long timestamp, string payload, string secret)
    {
        ArgumentNullException.ThrowIfNull(payload);
        return SignCore(webhookId, timestamp, default, secret, payload);
    }

    public string Sign(string webhookId, long timestamp, ReadOnlyMemory<byte> payload, string secret)
    {
        return SignCore(webhookId, timestamp, payload.Span, secret);
    }

    public string Sign(string webhookId, DateTimeOffset timestamp, ReadOnlyMemory<byte> payload, string secret)
    {
        return SignCore(webhookId, timestamp.ToUnixTimeSeconds(), payload.Span, secret);
    }

    public string Sign(string webhookId, long timestamp, string payload, IEnumerable<string> secrets)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(secrets);
        return SignCore(webhookId, timestamp, default, null, payload, secrets);
    }

    public string Sign(string webhookId, long timestamp, ReadOnlyMemory<byte> payload, IEnumerable<string> secrets)
    {
        ArgumentNullException.ThrowIfNull(secrets);

        return SignCore(webhookId, timestamp, payload.Span, null, null, secrets);
    }

    public WebhookSigningHeaders CreateHeaders(string webhookId, DateTimeOffset timestamp, string payload, IEnumerable<string> secrets)
    {
        long unixTimestamp = timestamp.ToUnixTimeSeconds();
        string signature = Sign(webhookId, unixTimestamp, payload, secrets);

        return new WebhookSigningHeaders(webhookId, unixTimestamp, signature);
    }

    public WebhookSigningHeaders CreateHeaders(string webhookId, DateTimeOffset timestamp, ReadOnlyMemory<byte> payload, IEnumerable<string> secrets)
    {
        long unixTimestamp = timestamp.ToUnixTimeSeconds();
        string signature = Sign(webhookId, unixTimestamp, payload, secrets);

        return new WebhookSigningHeaders(webhookId, unixTimestamp, signature);
    }

    public SignedWebhook Create<T>(string webhookId, DateTimeOffset timestamp, T payload, string secret, JsonTypeInfo<T> typeInfo)
    {
        ArgumentNullException.ThrowIfNull(payload);

        byte[] serializedPayload = JsonUtil.SerializeToUtf8Bytes(payload, typeInfo);
        long unixTimestamp = timestamp.ToUnixTimeSeconds();
        string signature = SignCore(webhookId, unixTimestamp, serializedPayload, secret);
        var headers = new WebhookSigningHeaders(webhookId, unixTimestamp, signature);

        return new SignedWebhook(serializedPayload, headers);
    }

    public SignedWebhook Create<T>(string webhookId, DateTimeOffset timestamp, T payload, IEnumerable<string> secrets,
        JsonTypeInfo<T> typeInfo)
    {
        ArgumentNullException.ThrowIfNull(payload);

        byte[] serializedPayload = JsonUtil.SerializeToUtf8Bytes(payload, typeInfo);
        WebhookSigningHeaders headers = CreateHeaders(webhookId, timestamp, serializedPayload, secrets);

        return new SignedWebhook(serializedPayload, headers);
    }

    private static string SignCore(string webhookId, long timestamp, ReadOnlySpan<byte> payload, string? secret,
        string? text = null, IEnumerable<string>? secrets = null)
    {
        string[]? rotation = secrets as string[];
        // Derived lists can override enumeration order.
        List<string>? list = secrets?.GetType() == typeof(List<string>) ? (List<string>)secrets : null;
        int count = rotation?.Length ?? list?.Count ?? -1;
        using IEnumerator<string>? keys = count < 0 ? secrets?.GetEnumerator() : null;
        if (count == 0 || (keys is not null && !keys.MoveNext()))
            throw new ArgumentException("At least one signing secret is required.", nameof(secrets));

        ValidateWebhookId(webhookId);
        Span<byte> timestampBytes = stackalloc byte[20];
        if (!Utf8Formatter.TryFormat(timestamp, timestampBytes, out int timestampLength))
            throw new InvalidOperationException("The webhook timestamp could not be formatted.");

        int payloadLength = text is null ? payload.Length : Encoding.UTF8.GetByteCount(text);
        int size = checked(Encoding.UTF8.GetByteCount(webhookId) + timestampLength + 2 + payloadLength);
        byte[]? rented = null;
        Span<byte> content = size <= WebhooksSigningConstants.StackAllocationThreshold
            ? stackalloc byte[size]
            : (rented = ArrayPool<byte>.Shared.Rent(size)).AsSpan(0, size);

        try
        {
            int written = Encoding.UTF8.GetBytes(webhookId, content);
            content[written++] = (byte) '.';
            timestampBytes[..timestampLength].CopyTo(content[written..]);
            written += timestampLength;
            content[written++] = (byte) '.';
            if (text is null)
                payload.CopyTo(content[written..]);
            else
                Encoding.UTF8.GetBytes(text, content[written..]);

            // A rotation normally needs two signatures. Reuse the exact same signed bytes for every key.
            int length = WebhooksSigningConstants.SignaturePrefix.Length + Base64.GetMaxEncodedToUtf8Length(WebhooksSigningConstants.SignatureLength);
            if (count > 0)
            {
                int total = checked(count * (length + 1) - 1);
                char[]? rentedSignatures = null;
                Span<char> output = total <= 256 ? stackalloc char[total] : (rentedSignatures = ArrayPool<char>.Shared.Rent(total)).AsSpan(0, total);
                try
                {
                    List<string>.Enumerator iterator = list?.GetEnumerator() ?? default;
                    for (int i = 0; i < count; i++)
                    {
                        int start = i * (length + 1);
                        if (start != 0)
                            output[start - 1] = ' ';
                        if (rotation is null && !iterator.MoveNext())
                            throw new InvalidOperationException("The signing key list changed during enumeration.");
                        WriteSignature(content, rotation is null ? iterator.Current : rotation[i], output.Slice(start, length));
                    }
                    return new string(output);
                }
                finally
                {
                    if (rentedSignatures is not null)
                    {
                        output.Clear();
                        ArrayPool<char>.Shared.Return(rentedSignatures);
                    }
                }
            }

            Span<char> signatures = stackalloc char[length * 2 + 1];
            WriteSignature(content, keys is null ? secret : keys.Current, signatures[..length]);
            if (keys is null || !keys.MoveNext())
                return new string(signatures[..length]);

            signatures[length] = ' ';
            WriteSignature(content, keys.Current, signatures[(length + 1)..]);
            if (!keys.MoveNext())
                return new string(signatures);

            var builder = new PooledStringBuilder(stackalloc char[256]);
            try
            {
                builder.Append(signatures);
                do
                {
                    // Clear each rented buffer before returning it, including on growth.
                    if (builder.Capacity - builder.Length <= length)
                    {
                        var larger = new PooledStringBuilder(checked(builder.Length + length + 1));
                        larger.Append(builder.AsSpan());
                        builder.Dispose(clear: true);
                        builder = larger;
                    }

                    builder.Append(' ');
                    WriteSignature(content, keys.Current, builder.AppendSpan(length));
                } while (keys.MoveNext());

                return builder.ToString();
            }
            finally
            {
                builder.Dispose(clear: true);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
            if (rented is not null)
                ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private static void WriteSignature(ReadOnlySpan<byte> content, string? secret, Span<char> destination)
    {
        if (string.IsNullOrWhiteSpace(secret))
            throw new ArgumentException("A signing secret is required.", nameof(secret));

        ReadOnlySpan<char> encoded = secret;
        if (encoded.StartsWith(WebhooksSigningConstants.SecretPrefix, StringComparison.Ordinal))
            encoded = encoded[WebhooksSigningConstants.SecretPrefix.Length..];

        int length = checked((encoded.Length + 3) & ~3);
        char[]? rentedText = null;
        byte[]? rentedKey = null;
        Span<char> padded = length == encoded.Length ? default : length <= 128 ? stackalloc char[length] : (rentedText = ArrayPool<char>.Shared.Rent(length)).AsSpan(0, length);
        int capacity = Base64.GetMaxDecodedFromUtf8Length(length);
        Span<byte> key = capacity <= 128 ? stackalloc byte[capacity] : (rentedKey = ArrayPool<byte>.Shared.Rent(capacity)).AsSpan(0, capacity);
        try
        {
            if (!padded.IsEmpty)
            {
                encoded.CopyTo(padded);
                padded[encoded.Length..].Fill('=');
            }
            if (!Convert.TryFromBase64Chars(padded.IsEmpty ? encoded : padded, key, out int written))
                throw new ArgumentException("The signing secret must be base64 encoded, optionally prefixed with 'whsec_'.", nameof(secret), new FormatException());
            if (written == 0)
                throw new ArgumentException("A signing secret is required.", nameof(secret));

            Span<byte> hash = stackalloc byte[WebhooksSigningConstants.SignatureLength];
            HMACSHA256.HashData(key[..written], content, hash);
            Encode(WebhooksSigningConstants.SignaturePrefix, hash, destination);
        }
        finally
        {
            padded.Clear();
            CryptographicOperations.ZeroMemory(key);
            if (rentedText is not null)
                ArrayPool<char>.Shared.Return(rentedText);
            if (rentedKey is not null)
                ArrayPool<byte>.Shared.Return(rentedKey);
        }
    }

    private static void Encode(string prefix, ReadOnlySpan<byte> value, Span<char> destination)
    {
        prefix.AsSpan().CopyTo(destination);
        if (!Convert.TryToBase64Chars(value, destination[prefix.Length..], out _))
            throw new InvalidOperationException("Insufficient space for Base64 encoding.");
    }

    private static void ValidateWebhookId(string webhookId)
    {
        if (webhookId.IsNullOrWhiteSpace())
            throw new ArgumentException("A webhook ID is required.", nameof(webhookId));

        if (webhookId.ContainsAny('.'))
            throw new ArgumentException("The webhook ID cannot contain '.'.", nameof(webhookId));
    }
}
