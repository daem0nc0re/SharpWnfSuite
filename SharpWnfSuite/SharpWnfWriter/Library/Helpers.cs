using Microsoft.Win32;
using SharpWnfWriter.Interop;
using System;
using System.Collections.Generic;
using System.Text;

namespace SharpWnfWriter.Library
{
    using NTSTATUS = Int32;

    internal class Helpers
    {
        public static bool WriteWnfStateNameData(
            WnfStateName stateName,
            byte[] data,
            int length)
        {
            NTSTATUS ntstatus = NativeMethods.NtUpdateWnfStateData(
                in stateName.Data,
                data,
                length,
                IntPtr.Zero,
                IntPtr.Zero,
                0,
                0);
            var nDosErrorCode = (int)NativeMethods.RtlNtStatusToDosError(ntstatus);
            NativeMethods.RtlSetLastWin32Error(nDosErrorCode);

            return (ntstatus == Win32Consts.STATUS_SUCCESS);
        }


        public static int GetMaxWnfStateNameDataSize(WnfStateName stateName)
        {
            byte[] sd = null;
            int nMaxSize = -1;
            var lifetimeKeyNames = new string[]
            {
                @"SYSTEM\CurrentControlSet\Control\Notifications",
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Notifications",
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\VolatileNotifications"
            };
            var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);

            foreach (var keyName in lifetimeKeyNames)
            {
                byte[] value = null;

                try
                {
                    using (var subkey = hklm.OpenSubKey(keyName, false))
                    {
                        value = (byte[])subkey.GetValue(stateName.Data.ToString("X16"));
                    }
                }
                catch (Exception) { }

                if (value != null)
                {
                    sd = value;
                    break;
                }
            }

            hklm.Close();

            if (sd != null)
            {
                var nSdSize = GetRelativeSecurityDescriptorSize(sd, 0);

                if ((nSdSize > 0) && (sd.Length >= (nSdSize + 4)))
                    nMaxSize = BitConverter.ToInt32(sd, nSdSize);
            }

            return nMaxSize;
        }


        public static bool GetOsVersionNumbers(out int nMajorVersion, out int nMinorVersion, out int nBuildNumber)
        {
            var bSuccess = true;
            var valueNames = new List<string>
            {
                @"CurrentMajorVersionNumber",
                @"CurrentMinorVersionNumber",
                @"CurrentBuildNumber"
            };
            var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
            nMajorVersion = 0;
            nMinorVersion = 0;
            nBuildNumber = 0;

            try
            {
                using (var subkey = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", false))
                {
                    foreach (var valueName in valueNames)
                    {
                        var value = subkey.GetValue(valueName);
                        if (value != null)
                        {
                            if (valueName.Equals("CurrentMajorVersionNumber"))
                                nMajorVersion = (int)value;
                            else if (valueName.Equals("CurrentMinorVersionNumber"))
                                nMinorVersion = (int)value;
                            else if (valueName.Equals("CurrentBuildNumber"))
                                nBuildNumber = Convert.ToInt32((string)value);
                        }
                    }
                }
            }
            catch (Exception) { }

            return bSuccess;
        }


        public static string GetOsVersionString(int nMajorVersion, int nMinorVersion, int nBuildNumber)
        {
            string versionString = null;

            if (nMajorVersion == 6)
            {
                if (nMinorVersion == 0)
                    versionString = "Windows Vista or Windows Server 2008";
                else if (nMinorVersion == 1)
                    versionString = "Windows 7 or Windows Server 2008 R2";
                else if (nMinorVersion == 2)
                    versionString = "Windows 8 or Windows Server 2012";
                else if (nMinorVersion == 3)
                    versionString = "Windows 8.1 or Windows Server 2012 R2";
            }
            else if ((nMajorVersion == 10) && (nMinorVersion == 0))
            {
                if (nBuildNumber == 10240)
                    versionString = "Windows 10 Version 1507";
                else if (nBuildNumber == 10586)
                    versionString = "Windows 10 Version 1511";
                else if (nBuildNumber == 14393)
                    versionString = "Windows 10 Version 1607 or Windows Server 2016";
                else if (nBuildNumber == 15063)
                    versionString = "Windows 10 Version 1703";
                else if (nBuildNumber == 16299)
                    versionString = "Windows 10 Version 1709";
                else if (nBuildNumber == 17134)
                    versionString = "Windows 10 Version 1803";
                else if (nBuildNumber == 17763)
                    versionString = "Windows 10 Version 1809 or Windows Server 2019";
                else if (nBuildNumber == 18362)
                    versionString = "Windows 10 Version 1903";
                else if (nBuildNumber == 18363)
                    versionString = "Windows 10 Version 1909";
                else if (nBuildNumber == 19041)
                    versionString = "Windows 10 Version 2004";
                else if (nBuildNumber == 19042)
                    versionString = "Windows 10 Version 20H2";
                else if (nBuildNumber == 19043)
                    versionString = "Windows 10 Version 21H1";
                else if (nBuildNumber == 19044)
                    versionString = "Windows 10 Version 21H2";
                else if (nBuildNumber == 19045)
                    versionString = "Windows 10 Version 22H2";
                else if (nBuildNumber == 20348)
                    versionString = "Windows Server 2022";
                else if (nBuildNumber == 22000)
                    versionString = "Windows 11 Version 21H2";
                else if (nBuildNumber == 22621)
                    versionString = "Windows 11 Version 22H2";
                else if (nBuildNumber == 22631)
                    versionString = "Windows 11 Version 23H2";
                else if (nBuildNumber == 26100)
                    versionString = "Windows 11 Version 24H2 or Windows Server 2025";
                else if (nBuildNumber == 26200)
                    versionString = "Windows 11 Version 25H2";
                else if ((nBuildNumber == 28000) || (nBuildNumber == 28020))
                    versionString = "Windows 11 Version 26H1";
                else if (nBuildNumber == 26300)
                    versionString = "Windows 11 Version 26H2";
            }

            return versionString;
        }


        public static int GetRelativeSecurityDescriptorSize(byte[] sd, int oft)
        {
            if ((sd == null) || (sd.Length < (oft + 20)) || ((sd[oft + 3] & 0x80) == 0))
                return -1;

            int nSdSize;
            int nIndex = 0;
            int nEntryOffset = 0;

            for (int i = 1; i < 5; i++)
            {
                var val = BitConverter.ToInt32(sd, oft + (i * 4));

                if (val > nEntryOffset)
                {
                    nEntryOffset = val;
                    nIndex = i;
                }
            }

            if (nIndex == 0)
                nSdSize = 20;
            else if (nIndex < 3)
                nSdSize = GetSidLength(sd, oft + nEntryOffset) + nEntryOffset;
            else
                nSdSize = BitConverter.ToUInt16(sd, oft + nEntryOffset + 2) + nEntryOffset;

            return nSdSize;
        }


        public static int GetSidLength(byte[] sid, int oft)
        {
            if ((sid == null) || (sid.Length < oft + 8) || (sid[oft] != 1))
                return -1;

            var nSubAuthorityCount = (int)sid[oft + 1];
            var nSidLength = 8 + (nSubAuthorityCount * 4);

            if (sid.Length < oft + nSidLength)
                return -1;

            return nSidLength;
        }


        public static string GetWnfStateName(ulong stateName)
        {
            var wnfStateName = new WnfStateName(stateName);
            byte[] tag = BitConverter.GetBytes(wnfStateName.OwnerTag);
            WNF_STATE_NAME_LIFETIME nameLifeTime = wnfStateName.NameLifeTime;
            string wnfName = null;

            if ((Globals.MajorVersion == 10) && (Globals.MinorVersion == 0))
            {
                if (Globals.BuildNumber == 10240)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_1507), stateName);
                else if (Globals.BuildNumber == 10586)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_1511), stateName);
                else if (Globals.BuildNumber == 14393)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_1607), stateName);
                else if (Globals.BuildNumber == 15063)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_1703), stateName);
                else if (Globals.BuildNumber == 16299)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_1709), stateName);
                else if (Globals.BuildNumber == 17134)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_1803), stateName);
                else if (Globals.BuildNumber == 17763)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_1809), stateName);
                else if (Globals.BuildNumber == 18362)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_1903_TO_1909), stateName);
                else if (Globals.BuildNumber == 18363)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_1903_TO_1909), stateName);
                else if (Globals.BuildNumber == 19041)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_2004_TO_21H1), stateName);
                else if (Globals.BuildNumber == 19042)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_2004_TO_21H1), stateName);
                else if (Globals.BuildNumber == 19043)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_2004_TO_21H1), stateName);
                else if (Globals.BuildNumber == 19044)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_21H2), stateName);
                else if (Globals.BuildNumber == 19045)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_22H2), stateName);
                else if (Globals.BuildNumber == 20348)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_2022), stateName);
                else if (Globals.BuildNumber == 22000)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_21H2), stateName);
                else if (Globals.BuildNumber == 22621)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_22H2), stateName);
                else if (Globals.BuildNumber == 22631)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_23H2), stateName);
                else if (Globals.BuildNumber == 26100)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_24H2), stateName);
                else if (Globals.BuildNumber == 26200)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_25H2), stateName);
                else if ((Globals.BuildNumber == 28000) || (Globals.BuildNumber == 28020))
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_26H1), stateName);
                else if (Globals.BuildNumber == 26300)
                    wnfName = Enum.GetName(typeof(WELL_KNOWN_WNF_NAME_26H2), stateName);
            }

            if (string.IsNullOrEmpty(wnfName))
            {
                if (nameLifeTime == WNF_STATE_NAME_LIFETIME.WellKnown)
                {
                    wnfName = string.Format("{0}.{1} 0x{2}",
                        Encoding.ASCII.GetString(tag).Trim('\0'),
                        wnfStateName.SequenceNumber.ToString("D3"),
                        stateName.ToString("X8"));
                }
                else
                {
                    wnfName = string.Format("0x{0}", stateName.ToString("X16"));
                }
            }

            return wnfName;
        }


        public static ulong GetWnfStateNameValue(string name)
        {
            ulong value;

            try
            {
                if (Globals.BuildNumber == 10240)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_1507), name);
                else if (Globals.BuildNumber == 10586)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_1511), name);
                else if (Globals.BuildNumber == 14393)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_1607), name);
                else if (Globals.BuildNumber == 15063)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_1703), name);
                else if (Globals.BuildNumber == 16299)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_1709), name);
                else if (Globals.BuildNumber == 17134)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_1803), name);
                else if (Globals.BuildNumber == 17763)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_1809), name);
                else if (Globals.BuildNumber == 18362)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_1903_TO_1909), name);
                else if (Globals.BuildNumber == 18363)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_1903_TO_1909), name);
                else if (Globals.BuildNumber == 19041)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_2004_TO_21H1), name);
                else if (Globals.BuildNumber == 19042)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_2004_TO_21H1), name);
                else if (Globals.BuildNumber == 19043)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_2004_TO_21H1), name);
                else if (Globals.BuildNumber == 19044)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_21H2), name);
                else if (Globals.BuildNumber == 19045)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_22H2), name);
                else if (Globals.BuildNumber == 20348)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_2022), name);
                else if (Globals.BuildNumber == 22000)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_21H2), name);
                else if (Globals.BuildNumber == 22621)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_22H2), name);
                else if (Globals.BuildNumber == 22631)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_23H2), name);
                else if (Globals.BuildNumber == 26100)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_24H2), name);
                else if (Globals.BuildNumber == 26200)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_25H2), name);
                else if ((Globals.BuildNumber == 28000) || (Globals.BuildNumber == 28020))
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_26H1), name);
                else if (Globals.BuildNumber == 26300)
                    value = (ulong)Enum.Parse(typeof(WELL_KNOWN_WNF_NAME_26H2), name);
                else
                    throw new NotSupportedException();
            }
            catch
            {
                try
                {
                    value = Convert.ToUInt64(name, 16);
                }
                catch
                {
                    value = 0;
                }
            }

            return value;
        }
    }
}
