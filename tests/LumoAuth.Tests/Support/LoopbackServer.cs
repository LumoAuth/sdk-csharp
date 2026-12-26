using System.Net;
using System.Net.Sockets;
using System.Text;

namespace LumoAuth.Tests.Support;

/// <summary>A small HTTP server on a loopback port that answers with raw text, for what an in-process handler cannot show: redirects and a body that stops.</summary>
public sealed class LoopbackServer : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly Func<string, string> _answer;
    private readonly bool _hold;
    private int _requests;

    /// <param name="answer">the raw answer for the head of a request</param>
    /// <param name="hold">keep the connection open after the answer, without sending more</param>
    public LoopbackServer(Func<string, string> answer, bool hold = false)
    {
        _answer = answer;
        _hold = hold;
        _listener.Start();
        _ = Task.Run(AcceptAsync);
    }

    public string Url => "http://127.0.0.1:" + ((IPEndPoint)_listener.LocalEndpoint).Port;

    public int Requests => Volatile.Read(ref _requests);

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                _ = Task.Run(() => ServeAsync(client));
            }
        }
        catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException)
        {
            // The test is over.
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                var stream = client.GetStream();
                var part = new byte[8192];
                var text = new StringBuilder();
                while (!text.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
                {
                    var count = await stream.ReadAsync(part, _stop.Token);
                    if (count == 0)
                    {
                        return;
                    }
                    text.Append(Encoding.ASCII.GetString(part, 0, count));
                }
                Interlocked.Increment(ref _requests);
                await stream.WriteAsync(Encoding.ASCII.GetBytes(_answer(text.ToString())), _stop.Token);
                await Task.Delay(_hold ? Timeout.InfiniteTimeSpan : TimeSpan.FromMilliseconds(50), _stop.Token);
            }
            catch (Exception e) when (e is OperationCanceledException or IOException)
            {
                // The client went away, or the test is over.
            }
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
        _stop.Dispose();
    }
}
