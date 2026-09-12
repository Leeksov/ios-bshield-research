// 0x2a3098 @ 0x2a3098
__int64 __fastcall sub_2A3098(__int64 a1)
{
  const char *v1; // x0
  objc_class *v3; // [xsp+28h] [xbp-18h]

  if ( dword_457780 == 0 ) /*0x2a30ec*/
  {
    dword_457780 = 1; /*0x2a3144*/
    qword_457788 = a1; /*0x2a3150*/
    off_457790 = NSGetUncaughtExceptionHandler(); /*0x2a315c*/
    NSSetUncaughtExceptionHandler(a1: (NSUncaughtExceptionHandler *)sub_2A2B7C); /*0x2a3168*/
    v3 = NSClassFromString(aClassName: &cfstr_Nsapplication.isa); /*0x2a3178*/
    v1 = NSSelectorFromString(aSelectorName: &cfstr_Reportexceptio.isa); /*0x2a319c*/
    qword_457798 = (__int64)class_getInstanceMethod(cls: v3, name: v1); /*0x2a31b0*/
    if ( qword_457798 != 0 ) /*0x2a31dc*/
      off_4577A0 = method_setImplementation(m: (Method)qword_457798, imp: (IMP)sub_2A3420); /*0x2a3224*/
  }
  return 1; /*0x2a32b8*/
}
