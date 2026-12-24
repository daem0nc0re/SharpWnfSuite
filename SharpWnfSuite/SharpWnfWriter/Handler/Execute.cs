using SharpWnfWriter.Library;
using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace SharpWnfWriter.Handler
{
    internal class Execute
    {
        public static void Run(CommandLineParser options)
        {
            if (options.GetFlag("help"))
            {
                options.GetHelp();
                return;
            }

            if (string.IsNullOrEmpty(options.GetValue("WNF_NAME")))
            {
                Console.WriteLine("[!] WNF State Name is required.\n");
                return;
            }

            byte[] data;

            if (options.GetFlag("empty"))
            {
                data = new byte[] { };
                Modules.UpdateWnfStateNameData(options.GetValue("WNF_NAME"), data);
            }
            else if (!string.IsNullOrEmpty(options.GetValue("byte")))
            {
                try
                {
                    byte val;

                    if (Regex.IsMatch(options.GetValue("byte"), "^0x[0-9a-f]{1,2}$", RegexOptions.IgnoreCase))
                        val = Convert.ToByte(options.GetValue("byte"), 16);
                    else
                        val = Convert.ToByte(options.GetValue("byte"));

                    data = new byte[] { val };
                    Modules.UpdateWnfStateNameData(options.GetValue("WNF_NAME"), data);
                }
                catch
                {
                    Console.WriteLine("[!] Failed to parse byte value.");
                }
            }
            else if (!string.IsNullOrEmpty(options.GetValue("word")))
            {
                try
                {
                    short val;

                    if (Regex.IsMatch(options.GetValue("word"), "^0x[0-9a-f]{1,4}$", RegexOptions.IgnoreCase))
                        val = Convert.ToInt16(options.GetValue("word"), 16);
                    else
                        val = Convert.ToInt16(options.GetValue("word"));

                    data = BitConverter.GetBytes(val);
                    Modules.UpdateWnfStateNameData(options.GetValue("WNF_NAME"), data);
                }
                catch
                {
                    Console.WriteLine("[!] Failed to parse Int16 value.");
                }
            }
            else if (!string.IsNullOrEmpty(options.GetValue("dword")))
            {
                try
                {
                    int val;

                    if (Regex.IsMatch(options.GetValue("dword"), "^0x[0-9a-f]{1,8}$", RegexOptions.IgnoreCase))
                        val = Convert.ToInt32(options.GetValue("dword"), 16);
                    else
                        val = Convert.ToInt32(options.GetValue("dword"));

                    data = BitConverter.GetBytes(val);
                    Modules.UpdateWnfStateNameData(options.GetValue("WNF_NAME"), data);
                }
                catch
                {
                    Console.WriteLine("[!] Failed to parse Int32 value.");
                }
            }
            else if (!string.IsNullOrEmpty(options.GetValue("qword")))
            {
                try
                {
                    long val;

                    if (Regex.IsMatch(options.GetValue("qword"), "^0x[0-9a-f]{1,16}$", RegexOptions.IgnoreCase))
                        val = Convert.ToInt64(options.GetValue("qword"), 16);
                    else
                        val = Convert.ToInt64(options.GetValue("qword"));

                    data = BitConverter.GetBytes(val);
                    Modules.UpdateWnfStateNameData(options.GetValue("WNF_NAME"), data);
                }
                catch
                {
                    Console.WriteLine("[!] Failed to parse Int64 value.");
                }
            }
            else if (!string.IsNullOrEmpty(options.GetValue("ascii")))
            {
                data = Encoding.ASCII.GetBytes(options.GetValue("ascii"));
                Modules.UpdateWnfStateNameData(options.GetValue("WNF_NAME"), data);
            }
            else if (!string.IsNullOrEmpty(options.GetValue("unicode")))
            {
                data = Encoding.Unicode.GetBytes(options.GetValue("unicode"));
                Modules.UpdateWnfStateNameData(options.GetValue("WNF_NAME"), data);
            }
            else if (!string.IsNullOrEmpty(options.GetValue("file")))
            {
                try
                {
                    var filePath = Path.GetFullPath(options.GetValue("file"));
                    Console.WriteLine("[*] Reading input file from '{0}'...", filePath);

                    data = File.ReadAllBytes(filePath);
                    Modules.UpdateWnfStateNameData(options.GetValue("WNF_NAME"), data);
                }
                catch
                {
                    Console.WriteLine("[!] Failed to reat input file.");
                }
            }
            else
            {
                Console.WriteLine("[!] Input data must be specified.");
            }

            Console.WriteLine();
        }
    }
}
