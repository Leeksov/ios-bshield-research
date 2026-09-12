// 0x11cb98 @ 0x11cb98
__int64 __fastcall sub_11CB98(__SecTrust *a1)
{
  void *v1; // x0
  __int64 v3; // [xsp+8h] [xbp-F8h]
  char v4; // [xsp+56h] [xbp-AAh]
  char v5; // [xsp+57h] [xbp-A9h] BYREF
  _BYTE v6[24]; // [xsp+58h] [xbp-A8h] BYREF
  __int64 v7; // [xsp+70h] [xbp-90h] BYREF
  int *v8; // [xsp+78h] [xbp-88h] BYREF
  __int64 v9; // [xsp+80h] [xbp-80h]
  const UInt8 *v10; // [xsp+88h] [xbp-78h] BYREF
  CFIndex Length; // [xsp+90h] [xbp-70h]
  const UInt8 *BytePtr; // [xsp+98h] [xbp-68h]
  CFDataRef v13; // [xsp+A0h] [xbp-60h]
  SecCertificateRef CertificateAtIndex; // [xsp+A8h] [xbp-58h]
  int v15; // [xsp+B0h] [xbp-50h]
  CFIndex CertificateCount; // [xsp+C0h] [xbp-40h]
  _BYTE v17[24]; // [xsp+C8h] [xbp-38h] BYREF
  SecTrustRef v18; // [xsp+E0h] [xbp-20h]
  char v19; // [xsp+EFh] [xbp-11h]

  v18 = a1; /*0x11cbb0*/
  sub_B1A38(a1: v17); /*0x11cbb8*/
  CertificateCount = SecTrustGetCertificateCount(trust: v18); /*0x11cbd4*/
  if ( CertificateCount != 0 ) /*0x11cbdc*/
  {
    CertificateAtIndex = SecTrustGetCertificateAtIndex(trust: v18, ix: CertificateCount - 1); /*0x11cc30*/
    if ( CertificateAtIndex != nullptr ) /*0x11cc38*/
    {
      v13 = SecCertificateCopyData(certificate: CertificateAtIndex); /*0x11cc70*/
      BytePtr = CFDataGetBytePtr(theData: v13); /*0x11cc88*/
      Length = CFDataGetLength(theData: v13); /*0x11cca0*/
      v10 = BytePtr; /*0x11ccac*/
      v9 = sub_253044(a1: 0, a2: &v10, a3: Length); /*0x11ccc8*/
      if ( v9 != 0 ) /*0x11ccd0*/
      {
        v8 = nullptr; /*0x11cd04*/
        v7 = 0; /*0x11cd0c*/
        sub_25305C(a1: &v8, a2: &v7, a3: v9); /*0x11cd14*/
        if ( v8 != nullptr ) /*0x11cd20*/
        {
          sub_B1644(a1: v6, a2: *v8); /*0x11cd68*/
          v1 = (void *)sub_4E10(a1: v6); /*0x11cd74*/
          memcpy(__dst: v1, __src: *(const void **)((char *)&dword_8 + (_QWORD)v8), __n: *v8); /*0x11cd88*/
          sub_253050(a1: v9); /*0x11cd90*/
          CFRelease(cf: v13); /*0x11cd9c*/
          v4 = sub_1039FC(a1: &v5, a2: v6) & 1; /*0x11cdc0*/
          if ( v4 == 0 ) /*0x11cdc8*/
          {
            v3 = sub_103BF8(); /*0x11cdd4*/
            sub_103DF8(a1: v3, a2: 1); /*0x11cde8*/
          }
          v19 = v4; /*0x11ce18*/
          v15 = 1; /*0x11ce20*/
          sub_4D5C(a1: (__int64)v6); /*0x11ce28*/
        }
        else
        {
          sub_253050(a1: v9); /*0x11cd2c*/
          CFRelease(cf: v13); /*0x11cd38*/
          v19 = 1; /*0x11cd4c*/
          v15 = 1; /*0x11cd54*/
        }
      }
      else
      {
        CFRelease(cf: v13); /*0x11ccdc*/
        v19 = 1; /*0x11ccf0*/
        v15 = 1; /*0x11ccf8*/
      }
    }
    else
    {
      v19 = 1; /*0x11cc4c*/
      v15 = 1; /*0x11cc54*/
    }
  }
  else
  {
    v19 = 1; /*0x11cbf0*/
    v15 = 1; /*0x11cbf8*/
  }
  sub_4D5C(a1: (__int64)v17); /*0x11ce34*/
  return v19 & 1; /*0x11ce4c*/
}
