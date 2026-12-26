using System.Globalization;
using System.Text.Json;
using LumoAuth.Errors;

namespace LumoAuth.Internal;

/// <summary>
/// The one request of a redemption (<c>approvals.redeem</c>, <c>jit.redeem</c>). It is sent once and never repeated,
/// because a second request could spend a second use. Only HTTP 200 with <c>redeemed</c> as the JSON boolean
/// <c>true</c> is a redemption.
/// </summary>
internal static class RedeemCall
{
    private const string NotConfirmed = "LumoAuth did not confirm the redemption, so the action must not run";

    /// <summary>Sends the request and returns the confirmed answer.</summary>
    /// <exception cref="LumoAuthApiException">An error status: the usual class, with the body's <c>error</c> as its code.</exception>
    /// <exception cref="LumoAuthApprovalDeniedException">A 2xx answer that does not confirm the redemption.</exception>
    /// <exception cref="LumoAuthNetworkException">LumoAuth could not be reached.</exception>
    public static async Task<JsonElement> SendAsync(HttpTransport http, Routes.Route route, ApiRequest request, CancellationToken cancellationToken)
    {
        using var response = await http.SendBufferedAsync(route.Method, route.Path, request, cancellationToken).ConfigureAwait(false);
        var bytes = await HttpTransport.ReadBodyAsync(response, cancellationToken).ConfigureAwait(false);
        var status = (int)response.StatusCode;
        if (status is < 200 or >= 300)
        {
            throw HttpTransport.ErrorFromResponse(response, bytes);
        }
        JsonElement? parsed = null;
        if (!HttpTransport.IsBlank(bytes))
        {
            try
            {
                parsed = Json.Parse(bytes, "the redemption");
            }
            catch (LumoAuthException e)
            {
                throw new LumoAuthApprovalDeniedException(NotConfirmed + ": the answer is not JSON", "not_redeemed", e);
            }
        }
        if (status != 200 || parsed is not { ValueKind: JsonValueKind.Object } answer
            || !answer.TryGetProperty("redeemed", out var redeemed) || redeemed.ValueKind != JsonValueKind.True)
        {
            throw new LumoAuthApprovalDeniedException(NotConfirmed, "not_redeemed");
        }
        return answer.Clone();
    }

    public static int? Whole(JsonElement answer, string name)
        => answer.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number) ? number : null;

    public static string? Text(JsonElement answer, string name)
        => answer.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    public static DateTimeOffset? Time(JsonElement answer, string name)
        => Text(answer, name) is { } text && DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time) ? time : null;

    public static JsonElement? Object(JsonElement answer, string name)
        => answer.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Object ? value : null;
}
