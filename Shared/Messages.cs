using System;
using System.Text.Json;

namespace Shared
{
    // ===================== Kerberos Message Types =====================

    /// <summary>
    /// AS_REQ: Client -> KDC (AS) - Request TGT
    /// </summary>
    public class AS_REQ
    {
        public string ID_c { get; set; }      // Client ID
        public string ID_tgs { get; set; }    // TGS ID
        public long TS1 { get; set; }          // Timestamp

        public string Serialize() => JsonSerializer.Serialize(this);
        public static AS_REQ Deserialize(string json) => JsonSerializer.Deserialize<AS_REQ>(json);
    }

    /// <summary>
    /// AS_REP: KDC (AS) -> Client - Return TGT + session key
    /// </summary>
    public class AS_REP
    {
        // Encrypted with K_c (client's key)
        public string E_Kc { get; set; }   // {K_c_tgs, ID_tgs, TS2, Lifetime2, Ticket_tgs} encrypted with K_c

        public string Serialize() => JsonSerializer.Serialize(this);
        public static AS_REP Deserialize(string json) => JsonSerializer.Deserialize<AS_REP>(json);
    }

    /// <summary>
    /// Inner content of AS_REP encrypted with K_c
    /// </summary>
    public class AS_REP_Inner
    {
        public string K_c_tgs { get; set; }   // Session key between client and TGS
        public string ID_tgs { get; set; }
        public long TS2 { get; set; }
        public int Lifetime2 { get; set; }     // Ticket lifetime in seconds
        public string Ticket_tgs { get; set; } // Encrypted TGT (opaque to client)

        public string Serialize() => JsonSerializer.Serialize(this);
        public static AS_REP_Inner Deserialize(string json) => JsonSerializer.Deserialize<AS_REP_Inner>(json);
    }

    /// <summary>
    /// Ticket_tgs: encrypted with K_tgs (TGS secret key) - opaque to client
    /// </summary>
    public class Ticket_TGS
    {
        public string K_c_tgs { get; set; }   // Session key
        public string ID_c { get; set; }
        public string AD_c { get; set; }       // Client address
        public long TS2 { get; set; }
        public int Lifetime2 { get; set; }

        public string Serialize() => JsonSerializer.Serialize(this);
        public static Ticket_TGS Deserialize(string json) => JsonSerializer.Deserialize<Ticket_TGS>(json);
    }

    /// <summary>
    /// TGS_REQ: Client -> KDC (TGS) - Request service ticket
    /// </summary>
    public class TGS_REQ
    {
        public string ID_v { get; set; }          // Service ID
        public long TS3 { get; set; }              // Timestamp
        public string Ticket_tgs { get; set; }     // TGT (encrypted, opaque)
        public string Authenticator_c { get; set; } // {ID_c, AD_c, TS3} encrypted with K_c_tgs

        public string Serialize() => JsonSerializer.Serialize(this);
        public static TGS_REQ Deserialize(string json) => JsonSerializer.Deserialize<TGS_REQ>(json);
    }

    /// <summary>
    /// Authenticator: used in TGS_REQ and AP_REQ
    /// </summary>
    public class Authenticator
    {
        public string ID_c { get; set; }
        public string AD_c { get; set; }
        public long TS { get; set; }

        public string Serialize() => JsonSerializer.Serialize(this);
        public static Authenticator Deserialize(string json) => JsonSerializer.Deserialize<Authenticator>(json);
    }

    /// <summary>
    /// TGS_REP: KDC (TGS) -> Client - Return service ticket
    /// </summary>
    public class TGS_REP
    {
        // Encrypted with K_c_tgs
        public string E_Kctgs { get; set; }

        public string Serialize() => JsonSerializer.Serialize(this);
        public static TGS_REP Deserialize(string json) => JsonSerializer.Deserialize<TGS_REP>(json);
    }

    /// <summary>
    /// Inner content of TGS_REP encrypted with K_c_tgs
    /// </summary>
    public class TGS_REP_Inner
    {
        public string K_c_v { get; set; }      // Session key between client and service
        public string ID_v { get; set; }       // Service ID
        public long TS4 { get; set; }
        public int Lifetime4 { get; set; }
        public string Ticket_v { get; set; }   // Service ticket (encrypted with K_v)

        public string Serialize() => JsonSerializer.Serialize(this);
        public static TGS_REP_Inner Deserialize(string json) => JsonSerializer.Deserialize<TGS_REP_Inner>(json);
    }

    /// <summary>
    /// Ticket_v: service ticket encrypted with K_v (service secret key)
    /// </summary>
    public class Ticket_V
    {
        public string K_c_v { get; set; }    // Session key
        public string ID_c { get; set; }
        public string AD_c { get; set; }
        public long TS4 { get; set; }
        public int Lifetime4 { get; set; }

        public string Serialize() => JsonSerializer.Serialize(this);
        public static Ticket_V Deserialize(string json) => JsonSerializer.Deserialize<Ticket_V>(json);
    }

    /// <summary>
    /// AP_REQ: Client -> Service Server - Authentication request
    /// </summary>
    public class AP_REQ
    {
        public string Ticket_v { get; set; }       // Service ticket (encrypted, opaque)
        public string Authenticator_c { get; set; } // {ID_c, AD_c, TS5} encrypted with K_c_v

        public string Serialize() => JsonSerializer.Serialize(this);
        public static AP_REQ Deserialize(string json) => JsonSerializer.Deserialize<AP_REQ>(json);
    }

    /// <summary>
    /// SERVICE_REQ: Client -> Service - Authenticated service request
    /// </summary>
    public class SERVICE_REQ
    {
        public string Ticket_v { get; set; }
        public string Authenticator_c { get; set; }
        public string EncryptedData { get; set; }  // {data} encrypted with K_c_v

        public string Serialize() => JsonSerializer.Serialize(this);
        public static SERVICE_REQ Deserialize(string json) => JsonSerializer.Deserialize<SERVICE_REQ>(json);
    }

    /// <summary>
    /// SERVICE_REP: Service -> Client - Service response
    /// </summary>
    public class SERVICE_REP
    {
        public string EncryptedData { get; set; }  // {result} encrypted with K_c_v

        public string Serialize() => JsonSerializer.Serialize(this);
        public static SERVICE_REP Deserialize(string json) => JsonSerializer.Deserialize<SERVICE_REP>(json);
    }
}
