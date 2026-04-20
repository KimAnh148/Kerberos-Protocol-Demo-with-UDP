using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Shared;

namespace Client
{
    class Program
    {
        // ================= Configuration =================
        const string KDC_HOST = "127.0.0.1";
        const int AS_PORT = 8090;
        const int TGS_PORT = 8092;
        const int SERVICE_PORT = 3000;
        const int CLIENT_PORT = 8082;

        // Client state (in-memory "credential cache")
        static string currentUser = null;
        static string currentPassword = null;
        static byte[] K_c = null;

        // TGT cache
        static string cached_Ticket_tgs = null;
        static string cached_K_c_tgs = null;
        static byte[] cached_K_c_tgs_bytes = null;
        static long tgt_expiry = 0;

        // Service ticket cache
        static string cached_Ticket_v = null;
        static string cached_K_c_v = null;
        static byte[] cached_K_c_v_bytes = null;
        static long sv_ticket_expiry = 0;

        static UdpClient udpClient;

        static void Main(string[] args)
        {
            udpClient = new UdpClient(CLIENT_PORT);
            Console.WriteLine("[CLIENT - LOG]: Server listening on port " + CLIENT_PORT + "...");
            Console.WriteLine("[CLIENT - LOG]: All cmds: help");

            while (true)
            {
                Console.Write("> ");
                string line = Console.ReadLine()?.Trim();
                if (string.IsNullOrEmpty(line)) continue;

                var parts = line.Split(' ');
                string cmd = parts[0].ToLower();

                try
                {
                    switch (cmd)
                    {
                        case "help":
                        case "h":
                            PrintHelp();
                            break;
                        case "sign-up":
                        case "0":
                            Console.WriteLine("[CLIENT - LOG]: [0] sign-up - (Demo: users are pre-registered in KDC)");
                            break;
                        case "req-tgt":
                        case "1":
                            if (parts.Length < 3) { Console.WriteLine("Usage: req-tgt [username] [tgs_id]  |  ex: 1 pen123 tgs1"); break; }
                            ReqTgt(parts[1], parts[2]);
                            break;
                        case "get-tgt":
                        case "2":
                            if (parts.Length < 2) { Console.WriteLine("Usage: get-tgt [password]  |  ex: 2 123456"); break; }
                            GetTgt(parts[1]);
                            break;
                        case "req-tv":
                        case "3":
                            if (parts.Length < 2) { Console.WriteLine("Usage: req-tv [server_id]  |  ex: 3 server1"); break; }
                            ReqTv(parts[1]);
                            break;
                        case "get-tv":
                        case "4":
                            GetTv();
                            break;
                        case "auth-v":
                        case "5":
                            AuthV();
                            break;
                        case "sv-upper":
                        case "6":
                            if (parts.Length < 2) { Console.WriteLine("Usage: sv-upper [data]  |  ex: 6 xin chao"); break; }
                            string data = string.Join(" ", parts[1..]);
                            SvUpper(data);
                            break;
                        case "exit":
                            Console.WriteLine("Bye!");
                            return;
                        default:
                            Console.WriteLine($"Unknown command: {cmd}. Type 'help' for list.");
                            break;
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[CLIENT - LOG]: Error: {ex.Message}");
                }
            }
        }

        static void PrintHelp()
        {
            Console.WriteLine("[CLIENT - LOG]: All cmds (co the dung so thay cho lenh):");
            Console.WriteLine("[CLIENT - LOG]: [0] sign-up    - params: [username] [password], ex: \"kimanh020 123456\");");
            Console.WriteLine("[CLIENT - LOG]: [1] req-tgt    - params: [username] [tgs_id],   ex: \"kimanh020 tgs1\"");
            Console.WriteLine("[CLIENT - LOG]: [2] get-tgt    - params: [password],            ex: \"123456\"");
            Console.WriteLine("[CLIENT - LOG]: [3] req-tv     - params: [server_id],           ex: \"server1\"");
            Console.WriteLine("[CLIENT - LOG]: [4] get-tv     - No params.");
            Console.WriteLine("[CLIENT - LOG]: [5] auth-v     - No params.");
            Console.WriteLine("[CLIENT - LOG]: [6] sv-upper   - params: [data],                ex: \"An toan mang nang cao\"");
            Console.WriteLine("[CLIENT - LOG]: exit           - No params.");
        }

        // ============================================================
        //  Step 1: req-tgt [username] [tgs_id]
        //  Send AS_REQ to Authentication Server
        // ============================================================
        static string pendingTgsId = null;
        static AS_REP pendingAsRep = null;

        static void ReqTgt(string username, string tgsId)
        {
            currentUser = username;
            pendingTgsId = tgsId;

            var req = new AS_REQ
            {
                ID_c = username,
                ID_tgs = tgsId,
                TS1 = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            };

            Console.WriteLine($"[CLIENT - LOG]: Sent [ID_c]: {req.ID_c}");
            Console.WriteLine($"[CLIENT - LOG]: Sent [ID_tgs]: {req.ID_tgs}");
            Console.WriteLine($"[CLIENT - LOG]: Sent [TS1]: {req.TS1}");

            string reqStr = req.Serialize();
            var bytes = Encoding.UTF8.GetBytes(reqStr);
            udpClient.Send(bytes, bytes.Length, KDC_HOST, AS_PORT);

            // Wait for response
            var remote = new IPEndPoint(IPAddress.Any, 0);
            var respBytes = udpClient.Receive(ref remote);
            string respStr = Encoding.UTF8.GetString(respBytes);

            if (respStr.StartsWith("ERROR"))
            {
                Console.WriteLine($"[CLIENT - LOG]: KDC Error: {respStr}");
                return;
            }

            pendingAsRep = AS_REP.Deserialize(respStr);
            Console.WriteLine($"[CLIENT - LOG]: Received [AS-response]: {pendingAsRep.E_Kc}");
        }

        // ============================================================
        //  Step 2: get-tgt [password]
        //  Decrypt AS_REP with client's key derived from password
        // ============================================================
        static void GetTgt(string password)
        {
            if (pendingAsRep == null)
            {
                Console.WriteLine("[CLIENT - LOG]: No pending AS response. Run req-tgt first.");
                return;
            }

            currentPassword = password;
            K_c = DESHelper.GenerateKey(password);

            // Try to decrypt
            string innerJson;
            try
            {
                innerJson = DESHelper.Decrypt(pendingAsRep.E_Kc, K_c);
            }
            catch
            {
                Console.WriteLine("[CLIENT - LOG]: Not valid response-tgt. Check your password.");
                return;
            }

            // Validate it's parseable
            AS_REP_Inner inner;
            try
            {
                inner = AS_REP_Inner.Deserialize(innerJson);
                if (string.IsNullOrEmpty(inner.K_c_tgs))
                    throw new Exception("Invalid content");
            }
            catch
            {
                Console.WriteLine("[CLIENT - LOG]: Not valid response-tgt. Check your password.");
                return;
            }

            Console.WriteLine($"[CLIENT - LOG]: Decrypted message: {innerJson}");
            Console.WriteLine($"[CLIENT - LOG]: Get [K_c,tgs]: {inner.K_c_tgs}");
            Console.WriteLine($"[CLIENT - LOG]: Get [ID_tgs]: {inner.ID_tgs}");
            Console.WriteLine($"[CLIENT - LOG]: Get [TS2]: {inner.TS2}");
            Console.WriteLine($"[CLIENT - LOG]: Get [Lifetime2]: {inner.Lifetime2}");
            Console.WriteLine($"[CLIENT - LOG]: Get [Ticket_tgs]: {inner.Ticket_tgs}");

            // Cache TGT
            cached_Ticket_tgs = inner.Ticket_tgs;
            cached_K_c_tgs = inner.K_c_tgs;
            cached_K_c_tgs_bytes = DESHelper.GenerateKey(inner.K_c_tgs);
            tgt_expiry = inner.TS2 + inner.Lifetime2;
        }

        // ============================================================
        //  Step 3: req-tv [server_id]
        //  Send TGS_REQ to TGS
        // ============================================================
        static TGS_REP pendingTgsRep = null;
        static string pendingServiceId = null;

        static void ReqTv(string serverId)
        {
            if (cached_Ticket_tgs == null)
            {
                Console.WriteLine("[CLIENT - LOG]: No TGT cached. Run req-tgt and get-tgt first.");
                return;
            }

            pendingServiceId = serverId;

            // Build Authenticator
            var auth = new Authenticator
            {
                ID_c = currentUser,
                AD_c = "127.0.0.1",
                TS = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            };
            string encAuth = DESHelper.Encrypt(auth.Serialize(), cached_K_c_tgs_bytes);

            var req = new TGS_REQ
            {
                ID_v = serverId,
                TS3 = auth.TS,
                Ticket_tgs = cached_Ticket_tgs,
                Authenticator_c = encAuth
            };

            Console.WriteLine($"[CLIENT - LOG]: Sent [ID_v]: {serverId}");
            Console.WriteLine($"[CLIENT - LOG]: Sent [Ticket_tgs]: {cached_Ticket_tgs[..Math.Min(40, cached_Ticket_tgs.Length)]}...");
            Console.WriteLine($"[CLIENT - LOG]: Sent [Authenticator_c | K_c,tgs]: {encAuth[..Math.Min(40, encAuth.Length)]}...");

            var bytes = Encoding.UTF8.GetBytes(req.Serialize());
            udpClient.Send(bytes, bytes.Length, KDC_HOST, TGS_PORT);

            var remote = new IPEndPoint(IPAddress.Any, 0);
            var respBytes = udpClient.Receive(ref remote);
            string respStr = Encoding.UTF8.GetString(respBytes);

            if (respStr.StartsWith("ERROR"))
            {
                Console.WriteLine($"[CLIENT - LOG]: TGS Error: {respStr}");
                return;
            }

            pendingTgsRep = TGS_REP.Deserialize(respStr);
            Console.WriteLine($"[CLIENT - LOG]: Received [TGS-response]: {pendingTgsRep.E_Kctgs}");
        }

        // ============================================================
        //  Step 4: get-tv
        //  Decrypt TGS_REP with K_c_tgs
        // ============================================================
        static void GetTv()
        {
            if (pendingTgsRep == null)
            {
                Console.WriteLine("[CLIENT - LOG]: No pending TGS response. Run req-tv first.");
                return;
            }

            string innerJson = DESHelper.Decrypt(pendingTgsRep.E_Kctgs, cached_K_c_tgs_bytes);
            var inner = TGS_REP_Inner.Deserialize(innerJson);

            Console.WriteLine($"[CLIENT - LOG]: Use [K_c,tgs]: {cached_K_c_tgs} to decrypt message.");
            Console.WriteLine($"[CLIENT - LOG]: Decrypted message: {innerJson}");
            Console.WriteLine($"[CLIENT - LOG]: Get [ID_v]: {inner.ID_v}");
            Console.WriteLine($"[CLIENT - LOG]: Get [TS4]: {inner.TS4}");
            Console.WriteLine($"[CLIENT - LOG]: Get [Ticket_v]: {inner.Ticket_v[..Math.Min(40, inner.Ticket_v.Length)]}...");

            cached_Ticket_v = inner.Ticket_v;
            cached_K_c_v = inner.K_c_v;
            cached_K_c_v_bytes = DESHelper.GenerateKey(inner.K_c_v);
            sv_ticket_expiry = inner.TS4 + inner.Lifetime4;
        }

        // ============================================================
        //  Step 5: auth-v
        //  Send AP_REQ to Service Server (authenticate)
        // ============================================================
        static void AuthV()
        {
            if (cached_Ticket_v == null)
            {
                Console.WriteLine("[CLIENT - LOG]: No service ticket. Run req-tv and get-tv first.");
                return;
            }

            var auth = new Authenticator
            {
                ID_c = currentUser,
                AD_c = "127.0.0.1",
                TS = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            };
            string encAuth = DESHelper.Encrypt(auth.Serialize(), cached_K_c_v_bytes);

            var apReq = new AP_REQ
            {
                Ticket_v = cached_Ticket_v,
                Authenticator_c = encAuth
            };

            Console.WriteLine($"[CLIENT - LOG]: Sent [Ticket_v]: {cached_Ticket_v[..Math.Min(40, cached_Ticket_v.Length)]}...");
            Console.WriteLine($"[CLIENT - LOG]: Sent [Authenticator_c | Key_c,v]: {encAuth[..Math.Min(40, encAuth.Length)]}...");

            var bytes = Encoding.UTF8.GetBytes(apReq.Serialize());
            udpClient.Send(bytes, bytes.Length, KDC_HOST, SERVICE_PORT);

            var remote = new IPEndPoint(IPAddress.Any, 0);
            var respBytes = udpClient.Receive(ref remote);
            string respStr = Encoding.UTF8.GetString(respBytes);

            if (respStr.StartsWith("ERROR"))
            {
                Console.WriteLine($"[CLIENT - LOG]: Auth Error: {respStr}");
                return;
            }

            Console.WriteLine("[CLIENT - LOG]: Auth success. Now you can use the service.");
        }

        // ============================================================
        //  Step 6: sv-upper [data]
        //  Send authenticated service request
        // ============================================================
        static void SvUpper(string data)
        {
            if (cached_Ticket_v == null || cached_K_c_v_bytes == null)
            {
                Console.WriteLine("[CLIENT - LOG]: Not authenticated. Run auth-v first.");
                return;
            }

            var auth = new Authenticator
            {
                ID_c = currentUser,
                AD_c = "127.0.0.1",
                TS = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
            };
            string encAuth = DESHelper.Encrypt(auth.Serialize(), cached_K_c_v_bytes);
            string encData = DESHelper.Encrypt(data, cached_K_c_v_bytes);

            var req = new SERVICE_REQ
            {
                Ticket_v = cached_Ticket_v,
                Authenticator_c = encAuth,
                EncryptedData = encData
            };

            Console.WriteLine($"[CLIENT - LOG]: Sent [Data]: {data}");

            var bytes = Encoding.UTF8.GetBytes(req.Serialize());
            udpClient.Send(bytes, bytes.Length, KDC_HOST, SERVICE_PORT);

            var remote = new IPEndPoint(IPAddress.Any, 0);
            var respBytes = udpClient.Receive(ref remote);
            string respStr = Encoding.UTF8.GetString(respBytes);

            if (respStr.StartsWith("ERROR"))
            {
                Console.WriteLine($"[CLIENT - LOG]: Service Error: {respStr}");
                return;
            }

            var rep = SERVICE_REP.Deserialize(respStr);
            string result = DESHelper.Decrypt(rep.EncryptedData, cached_K_c_v_bytes);
            Console.WriteLine($"[CLIENT - LOG]: Received [DATA]: To upper service: {result}");
        }
    }
}