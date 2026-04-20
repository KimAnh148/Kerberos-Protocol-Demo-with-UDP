using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Shared;

namespace ServiceServer
{
    class Program
    {
        const int SERVICE_PORT = 3000;
        const string SERVICE_ID = "server1";
        const string SERVICE_PASSWORD = "serverpass";

        static byte[] K_v = DESHelper.GenerateKey(SERVICE_PASSWORD);

        // Track authenticated sessions: ID_c -> K_c_v bytes
        static Dictionary<string, (byte[] keyBytes, string K_c_v, long expiry)> sessions = new();

        static void Main(string[] args)
        {
            Console.WriteLine($"[SERVICE SERVER - LOG]: Server listening on port {SERVICE_PORT}...");

            var udp = new UdpClient(SERVICE_PORT);

            while (true)
            {
                try
                {
                    var remote = new IPEndPoint(IPAddress.Any, 0);
                    var data = udp.Receive(ref remote);
                    string msgStr = Encoding.UTF8.GetString(data);
                    Console.WriteLine($"[SERVICE SERVER - LOG]: Message from {remote} on port {SERVICE_PORT}: {msgStr[..Math.Min(80, msgStr.Length)]}");

                    // Try to detect message type
                    if (msgStr.Contains("\"Ticket_v\"") && msgStr.Contains("\"EncryptedData\""))
                    {
                        HandleServiceRequest(udp, remote, msgStr);
                    }
                    else if (msgStr.Contains("\"Ticket_v\"") && msgStr.Contains("\"Authenticator_c\""))
                    {
                        HandleAuthRequest(udp, remote, msgStr);
                    }
                    else
                    {
                        var err = Encoding.UTF8.GetBytes("ERROR: Unknown message format");
                        udp.Send(err, err.Length, remote);
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[SERVICE SERVER - LOG]: Error: {ex.Message}");
                }
            }
        }

        // ============================================================
        //  Handle AP_REQ: Authenticate client
        // ============================================================
        static void HandleAuthRequest(UdpClient udp, IPEndPoint remote, string msgStr)
        {
            var apReq = AP_REQ.Deserialize(msgStr);

            // Decrypt Ticket_v with K_v
            string ticketJson;
            try
            {
                ticketJson = DESHelper.Decrypt(apReq.Ticket_v, K_v);
            }
            catch
            {
                var err = Encoding.UTF8.GetBytes("ERROR: Invalid service ticket");
                udp.Send(err, err.Length, remote);
                return;
            }

            var ticket = Ticket_V.Deserialize(ticketJson);

            // Check expiry
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (now > ticket.TS4 + ticket.Lifetime4)
            {
                var err = Encoding.UTF8.GetBytes("ERROR: Service ticket expired");
                udp.Send(err, err.Length, remote);
                return;
            }

            // Derive K_c_v from ticket
            byte[] K_c_v_bytes = DESHelper.GenerateKey(ticket.K_c_v);

            // Decrypt Authenticator
            string authJson;
            try
            {
                authJson = DESHelper.Decrypt(apReq.Authenticator_c, K_c_v_bytes);
            }
            catch
            {
                var err = Encoding.UTF8.GetBytes("ERROR: Invalid authenticator");
                udp.Send(err, err.Length, remote);
                return;
            }

            var auth = Authenticator.Deserialize(authJson);

            // Verify ID_c
            if (auth.ID_c != ticket.ID_c)
            {
                var err = Encoding.UTF8.GetBytes("ERROR: Identity mismatch");
                udp.Send(err, err.Length, remote);
                return;
            }

            // Store session
            sessions[ticket.ID_c] = (K_c_v_bytes, ticket.K_c_v, ticket.TS4 + ticket.Lifetime4);

            Console.WriteLine($"[SERVICE SERVER - LOG]: Client {ticket.ID_c} authenticated successfully.");
            Console.WriteLine($"[SERVICE SERVER - LOG]: service {now} {ticket.ID_c}");

            // Send success response
            string ok = "OK: Authenticated";
            var okBytes = Encoding.UTF8.GetBytes(ok);
            udp.Send(okBytes, okBytes.Length, remote);
        }

        // ============================================================
        //  Handle SERVICE_REQ: Perform uppercase service
        // ============================================================
        static void HandleServiceRequest(UdpClient udp, IPEndPoint remote, string msgStr)
        {
            var req = SERVICE_REQ.Deserialize(msgStr);

            // Decrypt Ticket_v to get client identity + session key
            string ticketJson;
            try
            {
                ticketJson = DESHelper.Decrypt(req.Ticket_v, K_v);
            }
            catch
            {
                var err = Encoding.UTF8.GetBytes("ERROR: Invalid service ticket");
                udp.Send(err, err.Length, remote);
                return;
            }

            var ticket = Ticket_V.Deserialize(ticketJson);

            // Check session
            if (!sessions.ContainsKey(ticket.ID_c))
            {
                var err = Encoding.UTF8.GetBytes("ERROR: Not authenticated. Run auth-v first.");
                udp.Send(err, err.Length, remote);
                return;
            }

            var session = sessions[ticket.ID_c];
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (now > session.expiry)
            {
                sessions.Remove(ticket.ID_c);
                var err = Encoding.UTF8.GetBytes("ERROR: Session expired");
                udp.Send(err, err.Length, remote);
                return;
            }

            // Decrypt data with K_c_v
            string plainData;
            try
            {
                plainData = DESHelper.Decrypt(req.EncryptedData, session.keyBytes);
            }
            catch
            {
                var err = Encoding.UTF8.GetBytes("ERROR: Cannot decrypt data");
                udp.Send(err, err.Length, remote);
                return;
            }

            // Perform service: uppercase
            string result = plainData.ToUpper();
            Console.WriteLine($"[SERVICE SERVER - LOG]: Client {ticket.ID_c} requested uppercase of: {plainData}");
            Console.WriteLine($"[SERVICE SERVER - LOG]: Result: {result}");

            // Encrypt result with K_c_v
            string encResult = DESHelper.Encrypt(result, session.keyBytes);
            var rep = new SERVICE_REP { EncryptedData = encResult };
            var repBytes = Encoding.UTF8.GetBytes(rep.Serialize());
            udp.Send(repBytes, repBytes.Length, remote);
        }
    }
}
