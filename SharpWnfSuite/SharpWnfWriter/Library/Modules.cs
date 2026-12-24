using SharpWnfWriter.Interop;
using System;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace SharpWnfWriter.Library
{
    internal class Modules
    {
        internal static bool UpdateWnfStateNameData(
            string wnfStateName,
            byte[] data)
        {
            bool bSuccess;
            string stateNameString;
            int nMaxSize;
            int nDataSize = data.Length;
            WnfStateName stateName = null;
            Console.WriteLine("[*] OS version is {0}.", Globals.OsVersion ?? "unspecified");

            if (Regex.IsMatch(wnfStateName, "^(0x)?[0-9a-f]{1,16}$", RegexOptions.IgnoreCase))
            {
                stateName = new WnfStateName(Convert.ToUInt64(wnfStateName, 16));
                stateNameString = Helpers.GetWnfStateName(stateName.Data);
            }
            else if (Regex.IsMatch(wnfStateName, "WNF(_[0-9a-z])+", RegexOptions.IgnoreCase))
            {
                var value = Helpers.GetWnfStateNameValue(wnfStateName.ToUpper());
                stateNameString = wnfStateName.ToUpper();

                if (value != 0)
                    stateName = new WnfStateName(value);
            }
            else
            {
                Console.WriteLine("[!] Invalid WNF State Name format.");
                return false;
            }

            if (stateName == null)
            {
                Console.WriteLine("[!] Failed to resolve WNF State Name.");
                return false;
            }
            else
            {
                Console.WriteLine("[*] WNF State Name: {0} (0x{1})",
                    stateNameString ?? "N/A",
                    stateName.Data.ToString("X16"));
            }

            nMaxSize = Helpers.GetMaxWnfStateNameDataSize(stateName);

            if ((nMaxSize != -1) && (nDataSize > nMaxSize))
            {
                Console.WriteLine("[!] Input data is larger than maximum size for the specified WNF State Name.");
                Console.WriteLine("[*] Input Data Size: {0} byte(s), Maximum Size: {1} byte(s)",
                    nDataSize,
                    nMaxSize);
                Console.WriteLine("[*] Shrinking the input data to {0} byte(s)...", nMaxSize);
                nDataSize = nMaxSize;
            }
            else if (nDataSize > 0x1000)
            {
                Console.WriteLine("[!] Input data is larger than 0x1000 bytes.");
                Console.WriteLine("[*] Input Data Size: {0} byte(s)", nDataSize);
                Console.WriteLine("[*] Shrinking the input data to 0x1000 byte(s)...");
                nDataSize = 0x1000;
            }

            if (nDataSize > 0)
            {
                Console.WriteLine("[*] Sending {0} byte(s) data to WNF State Name {1}...",
                    data.Length,
                    stateName.Data.ToString("X16"));
                Console.WriteLine("[*] Input Data:\n\n{0}", HexDump.Dump(data, (uint)nDataSize, 0));
            }
            else
            {
                Console.WriteLine("[*] Sending empty data.");
            }

            bSuccess = Helpers.WriteWnfStateNameData(stateName, data, nDataSize);

            if (bSuccess)
            {
                Console.WriteLine("[+] Data is sent successfully.");
            }
            else
            {
                Console.WriteLine("[-] Failed to send data (Error = 0x{0}).",
                    Marshal.GetLastWin32Error().ToString("X8"));
            }

            Console.WriteLine("[*] Done.");

            return bSuccess;
        }
    }
}
