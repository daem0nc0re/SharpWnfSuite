namespace SharpWnfWriter.Interop
{
    public enum WNF_DATA_SCOPE : uint
    {
        System = 0,
        Session,
        User,
        Process,
        Machine,
        PhysicalMachine,
        Max
    }

    public enum WNF_STATE_NAME_LIFETIME : uint
    {
        WellKnown = 0,
        Permanent,
        Volataile, // Persistent
        Temporary,
        Max
    }
}
