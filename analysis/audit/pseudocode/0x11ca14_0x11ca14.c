// 0x11ca14 @ 0x11ca14
bool __fastcall sub_11CA14(__SecTrust *a1, void *a2)
{
  SecTrustResultType v3; // [xsp+1Ch] [xbp-34h] BYREF
  int v4; // [xsp+20h] [xbp-30h]
  SecPolicyRef SSL; // [xsp+30h] [xbp-20h]
  id location; // [xsp+38h] [xbp-18h] BYREF
  SecTrustRef v7; // [xsp+40h] [xbp-10h]
  bool v8; // [xsp+4Fh] [xbp-1h]

  v7 = a1; /*0x11ca20*/
  location = nullptr; /*0x11ca28*/
  objc_storeStrong(&location, obj: a2); /*0x11ca2c*/
  SSL = SecPolicyCreateSSL(server: 1u, hostname: (CFStringRef)location); /*0x11ca48*/
  SecTrustSetPolicies(trust: v7, policies: SSL); /*0x11ca54*/
  CFRelease(cf: SSL); /*0x11ca60*/
  if ( (unsigned int)sub_11C954(a1: 12, a2: 0) != 0 ) /*0x11ca84*/
  {
    v8 = SecTrustEvaluateWithError(trust: v7, error: nullptr); /*0x11caac*/
    v4 = 1; /*0x11cab4*/
  }
  else
  {
    v3 = kSecTrustResultInvalid; /*0x11cadc*/
    if ( SecTrustEvaluate(trust: v7, result: &v3) != 0 ) /*0x11caf4*/
    {
      v8 = false; /*0x11cb08*/
      v4 = 1; /*0x11cb10*/
    }
    else if ( v3 == kSecTrustResultUnspecified || v3 == kSecTrustResultProceed ) /*0x11cb30*/
    {
      v8 = true; /*0x11cb60*/
      v4 = 1; /*0x11cb68*/
    }
    else
    {
      v8 = false; /*0x11cb44*/
      v4 = 1; /*0x11cb4c*/
    }
  }
  objc_storeStrong(&location, obj: nullptr); /*0x11cb78*/
  return v8; /*0x11cb8c*/
}
