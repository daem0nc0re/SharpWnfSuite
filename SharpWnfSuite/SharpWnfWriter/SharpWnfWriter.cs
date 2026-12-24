using SharpWnfWriter.Handler;
using System;

namespace SharpWnfWriter
{
    internal class SharpWnfWriter
    {
        static void Main(string[] args)
        {
            var options = new CommandLineParser();

            try
            {
                options.SetTitle("SharpWnfWriter - Tool to send data to Windows Notification Facility State Name");
                options.AddFlag(false, "h", "help", "Displays this help message.");
                options.AddFlag(false, "e", "empty", "Flag to send empty data.");
                options.AddParameter(false, "b", "byte", null, "Specifies a byte value to send.");
                options.AddParameter(false, "w", "word", null, "Specifies a Int16 value to send.");
                options.AddParameter(false, "d", "dword", null, "Specifies a Int32 value to send.");
                options.AddParameter(false, "q", "qword", null, "Specifies a Int64 value to send.");
                options.AddParameter(false, "a", "ascii", null, "Specifies a ASCII string to send.");
                options.AddParameter(false, "u", "unicode", null, "Specifies a Unicode string to send.");
                options.AddParameter(false, "f", "file", null, "Specifies a file path contains data to send.");
                options.AddArgument(true, "WNF_NAME", "WNF State Name.");
                options.Parse(args);
                Execute.Run(options);
            }
            catch (InvalidOperationException ex)
            {
                Console.WriteLine(ex.Message);
            }
            catch (ArgumentException ex)
            {
                options.GetHelp();
                Console.WriteLine(ex.Message);
            }
        }
    }
}
