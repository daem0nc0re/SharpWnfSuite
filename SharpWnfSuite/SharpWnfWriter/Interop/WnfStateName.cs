namespace SharpWnfWriter.Interop
{
    internal class WnfStateName
    {
        public readonly ulong Data;
        public readonly ulong DecodedData;
        public readonly uint Version;
        public readonly WNF_STATE_NAME_LIFETIME NameLifeTime;
        public readonly WNF_DATA_SCOPE DataScope;
        public readonly uint PermanentData;
        public readonly uint SequenceNumber;
        public readonly uint OwnerTag;
        private const ulong _StateNameKey = 0x41C64E6DA3BC0074UL;

        public WnfStateName(
            uint version,
            WNF_STATE_NAME_LIFETIME nameLifeTime,
            WNF_DATA_SCOPE dataScope,
            uint permanentData,
            uint sequenceNumber,
            uint ownerTag)
        {
            Version = version;
            NameLifeTime = nameLifeTime;
            DataScope = dataScope;
            PermanentData = permanentData;
            SequenceNumber = sequenceNumber;
            OwnerTag = ownerTag;
            DecodedData = (ulong)version & 0xF;
            DecodedData |= ((ulong)nameLifeTime & 0x3) << 4;
            DecodedData |= ((ulong)dataScope & 0xF) << 6;
            DecodedData |= ((ulong)permanentData & 0x1) << 10;
            DecodedData |= ((ulong)sequenceNumber & 0x1FFFFF) << 11;
            DecodedData |= ((ulong)ownerTag & 0xFFFFFFFF) << 32;
            Data = DecodedData ^ _StateNameKey;
        }


        public WnfStateName(ulong stateNameData)
        {
            DecodedData = stateNameData ^ _StateNameKey;
            Data = stateNameData;
            Version = (uint)(DecodedData & 0xF);
            NameLifeTime = (WNF_STATE_NAME_LIFETIME)((DecodedData >> 4) & 0x3);
            DataScope = (WNF_DATA_SCOPE)((DecodedData >> 6) & 0xF);
            PermanentData = (uint)((DecodedData >> 10) & 0x1);
            SequenceNumber = (uint)((DecodedData >> 11) & 0x1FFFFF);
            OwnerTag = (uint)((DecodedData >> 32) & 0xFFFFFFFF);
        }
    }
}
