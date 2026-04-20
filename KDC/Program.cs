using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Shared;

namespace KDC
{
    class Program
    {
        // ================= Configuration =================
        const int AS_PORT = 8090;   // Authentication Server port
        const int TGS_PORT = 8092;  // Ticket Granting Server port

        // Simulated user database: username -> password
        static Dictionary<string, string> UserDB = new()
        {
            { "kimanh020", "123456" },
            { "alice",  "alicepass" },
            { "bob",    "bobpass" }
        };

        // Registered services: serviceID -> service password
        static Dictionary<string, string> ServiceDB = new()
        {
            { "server1", "serverpass" },
            { "server2", "server2pass" }
        };

        // KDC TGS master key
        const string TGS_MASTER_PASSWORD = "tgsmasterkey";
        static byte[] K_tgs = DESHelper.GenerateKey(TGS_MASTER_PASSWORD);

        static void Main(string[] args)
        {
            Console.WriteLine("[KDC - LOG]: Server listening on port " + AS_PORT + "...");
            Console.WriteLine("[KDC - LOG]: Server listening on port " + TGS_PORT + "...");

            // Start AS and TGS on separate threads
            var asThread = new System.Threading.Thread(RunAS);
            var tgsThread = new System.Threading.Thread(RunTGS);
            asThread.IsBackground = true;
            tgsThread.IsBackground = true;
            asThread.Start();
            tgsThread.Start();

            Console.WriteLine("KDC running. Press Enter to exit.");
            Console.ReadLine();
        }

        // ============================================================
        //  Authentication Server (AS) - handles AS_REQ, returns AS_REP
        // ============================================================
        static void RunAS()
        {
            var udpAS = new UdpClient(AS_PORT);
            while (true)
            {
                try
                {
                    var remote = new IPEndPoint(IPAddress.Any, 0);
                    var data = udpAS.Receive(ref remote);
                    var msgStr = Encoding.UTF8.GetString(data);
                    Console.WriteLine($"[KDC - LOG]: Message from {remote}: {msgStr}");

                    // Parse AS_REQ
                    var req = AS_REQ.Deserialize(msgStr);

                    if (!UserDB.ContainsKey(req.ID_c))
                    {
                        Console.WriteLine($"[KDC - LOG]: Unknown client: {req.ID_c}");
                        var errBytes = Encoding.UTF8.GetBytes("ERROR: Unknown client");
                        udpAS.Send(errBytes, errBytes.Length, remote);
                        continue;
                    }

                    // Derive K_c from client's password
                    string clientPassword = UserDB[req.ID_c];
                    byte[] K_c = DESHelper.GenerateKey(clientPassword);

                    // Generate session key K_c_tgs (random)
                    string K_c_tgs = GenerateSessionKey();

                    // Timestamps
                    long TS2 = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                    int Lifetime2 = 3600; // 1 hour

                    // Build Ticket_TGS (encrypted with K_tgs - TGS master key)
                    var ticketTgs = new Ticket_TGS
                    {
                        K_c_tgs = K_c_tgs,
                        ID_c = req.ID_c,
                        AD_c = remote.Address.ToString(),
                        TS2 = TS2,
                        Lifetime2 = Lifetime2
                    };
                    string encryptedTicketTgs = DESHelper.Encrypt(ticketTgs.Serialize(), K_tgs);

                    // Build inner content of AS_REP (encrypted with K_c)
                    var inner = new AS_REP_Inner
                    {
                        K_c_tgs = K_c_tgs,
                        ID_tgs = req.ID_tgs,
                        TS2 = TS2,
                        Lifetime2 = Lifetime2,
                        Ticket_tgs = encryptedTicketTgs
                    };
                    string encInner = DESHelper.Encrypt(inner.Serialize(), K_c);

                    var rep = new AS_REP { E_Kc = encInner };
                    string repStr = rep.Serialize();

                    Console.WriteLine($"[KDC - LOG]: Sent AS_REP to {req.ID_c}");
                    var repBytes = Encoding.UTF8.GetBytes(repStr);
                    udpAS.Send(repBytes, repBytes.Length, remote);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[KDC - LOG]: AS Error: {ex.Message}");
                }
            }
        }

        // ============================================================
        //  Ticket Granting Server (TGS) - handles TGS_REQ, returns TGS_REP
        // ============================================================
        static void RunTGS()
        {
            var udpTGS = new UdpClient(TGS_PORT);
            while (true)
            {
                try
                {
                    var remote = new IPEndPoint(IPAddress.Any, 0);
                    var data = udpTGS.Receive(ref remote);
                    var msgStr = Encoding.UTF8.GetString(data);
                    Console.WriteLine($"[KDC - LOG]: Message from {remote}: {msgStr}");

                    var req = TGS_REQ.Deserialize(msgStr);

                    // Step 1: Decrypt TGT with K_tgs
                    string ticketJson;
                    try
                    {
                        ticketJson = DESHelper.Decrypt(req.Ticket_tgs, K_tgs);
                    }
                    catch
                    {
                        var err = Encoding.UTF8.GetBytes("ERROR: Invalid TGT");
                        udpTGS.Send(err, err.Length, remote);
                        continue;
                    }
                    var ticket = Ticket_TGS.Deserialize(ticketJson);

                    // Derive K_c_tgs from ticket
                    byte[] K_c_tgs_bytes = DESHelper.GenerateKey(ticket.K_c_tgs);

                    // Step 2: Decrypt Authenticator with K_c_tgs
                    string authJson;
                    try
                    {
                        authJson = DESHelper.Decrypt(req.Authenticator_c, K_c_tgs_bytes);
                    }
                    catch
                    {
                        var err = Encoding.UTF8.GetBytes("ERROR: Invalid Authenticator");
                        udpTGS.Send(err, err.Length, remote);
                        continue;
                    }
                    var auth = Authenticator.Deserialize(authJson);

                    // Step 3: Verify ID_c matches
                    if (auth.ID_c != ticket.ID_c)
                    {
                        var err = Encoding.UTF8.GetBytes("ERROR: ID mismatch");
                        udpTGS.Send(err, err.Length, remote);
                        continue;
                    }

                    // Step 4: Check ticket lifetime
                    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                    if (now > ticket.TS2 + ticket.Lifetime2)
                    {
                        var err = Encoding.UTF8.GetBytes("ERROR: Ticket expired");
                        udpTGS.Send(err, err.Length, remote);
                        continue;
                    }

                    // Step 5: Check service exists
                    if (!ServiceDB.ContainsKey(req.ID_v))
                    {
                        var err = Encoding.UTF8.GetBytes($"ERROR: Unknown service {req.ID_v}");
                        udpTGS.Send(err, err.Length, remote);
                        continue;
                    }

                    // Generate session key K_c_v
                    string K_c_v = GenerateSessionKey();
                    byte[] K_v = DESHelper.GenerateKey(ServiceDB[req.ID_v]);

                    long TS4 = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                    int Lifetime4 = 3600;

                    // Build Ticket_V encrypted with K_v
                    var ticketV = new Ticket_V
                    {
                        K_c_v = K_c_v,
                        ID_c = ticket.ID_c,
                        AD_c = ticket.AD_c,
                        TS4 = TS4,
                        Lifetime4 = Lifetime4
                    };
                    string encTicketV = DESHelper.Encrypt(ticketV.Serialize(), K_v);

                    // Build TGS_REP inner encrypted with K_c_tgs
                    var inner = new TGS_REP_Inner
                    {
                        K_c_v = K_c_v,
                        ID_v = req.ID_v,
                        TS4 = TS4,
                        Lifetime4 = Lifetime4,
                        Ticket_v = encTicketV
                    };
                    string encInner = DESHelper.Encrypt(inner.Serialize(), K_c_tgs_bytes);

                    var rep = new TGS_REP { E_Kctgs = encInner };
                    string repStr = rep.Serialize();

                    Console.WriteLine($"[KDC - LOG]: Sent TGS_REP to {ticket.ID_c} for service {req.ID_v}");
                    var repBytes = Encoding.UTF8.GetBytes(repStr);
                    udpTGS.Send(repBytes, repBytes.Length, remote);
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[KDC - LOG]: TGS Error: {ex.Message}");
                }
            }
        }

        static string GenerateSessionKey()
        {
            // Generate a random 16-char session key string
            var rng = new Random();
            var sb = new StringBuilder();
            for (int i = 0; i < 16; i++)
                sb.Append((char)('A' + rng.Next(26)));
            return sb.ToString();
        }
    }
}
