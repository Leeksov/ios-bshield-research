// 0x2a15a4 @ 0x2a15a4
__int64 __fastcall sub_2A15A4(__int64 a1)
{
  mach_port_t task; // [xsp+50h] [xbp-B0h]
  int __errnum; // [xsp+54h] [xbp-ACh]
  kern_return_t error_value; // [xsp+58h] [xbp-A8h]
  char v5; // [xsp+5Fh] [xbp-A1h]
  char v7; // [xsp+6Eh] [xbp-92h]
  kern_return_t exception_ports; // [xsp+70h] [xbp-90h]
  kern_return_t inserted; // [xsp+78h] [xbp-88h]
  kern_return_t v10; // [xsp+7Ch] [xbp-84h]
  int v11; // [xsp+80h] [xbp-80h]
  pthread_attr_t v12; // [xsp+A8h] [xbp-58h] BYREF

  v5 = 0; /*0x2a15f0*/
  task = mach_task_self_; /*0x2a1618*/
  if ( dword_457750 != 0 ) /*0x2a1650*/
  {
    v7 = 1; /*0x2a166c*/
    return v7 & 1; /*0x2a1684*/
  }
  dword_457750 = 1; /*0x2a16a8*/
  if ( !sub_2B2C98() ) /*0x2a16fc*/
  {
    qword_457758 = a1; /*0x2a1740*/
    exception_ports = task_get_exception_ports( /*0x2a1758*/
                        task,
                        exception_mask: 0x6Eu,
                        masks: dword_457668,
                        masksCnt: (mach_msg_type_number_t *)&dword_457748,
                        old_handlers: dword_4576A0,
                        old_behaviors: dword_4576D8,
                        old_flavors: dword_457710);
    if ( exception_ports == 0 ) /*0x2a17a4*/
    {
      if ( dword_45774C == 0 ) /*0x2a1848*/
      {
        error_value = mach_port_allocate(task, right: 1u, name: (mach_port_name_t *)&dword_45774C); /*0x2a1870*/
        if ( error_value != 0 ) /*0x2a18b4*/
        {
          mach_error_string(error_value); /*0x2a18c8*/
          goto LABEL_9; /*0x2a18e0*/
        }
        inserted = mach_port_insert_right(task, name: dword_45774C, poly: dword_45774C, polyPoly: 0x14u); /*0x2a1914*/
        if ( inserted != 0 ) /*0x2a1960*/
        {
          mach_error_string(error_value: inserted); /*0x2a1974*/
          goto LABEL_9; /*0x2a198c*/
        }
      }
      v10 = task_set_exception_ports( /*0x2a19dc*/
              task,
              exception_mask: 0x6Eu,
              new_port: dword_45774C,
              behavior: -2147483647,
              new_flavor: 5);
      if ( v10 != 0 ) /*0x2a1a28*/
      {
        mach_error_string(error_value: v10); /*0x2a1a3c*/
      }
      else
      {
        pthread_attr_init(a1: &v12); /*0x2a1a78*/
        v5 = 1; /*0x2a1a84*/
        pthread_attr_setdetachstate(a1: &v12, a2: 2); /*0x2a1a8c*/
        v11 = pthread_create( /*0x2a1ab0*/
                a1: (pthread_t *)&qword_457768,
                a2: &v12,
                a3: (void *(__cdecl *)(void *))sub_2A09BC,
                a4: "Crash Handler (Secondary)");
        if ( v11 != 0 ) /*0x2a1afc*/
        {
          strerror(__errnum: v11); /*0x2a1b10*/
        }
        else
        {
          dword_457764 = pthread_mach_thread_np(a1: (pthread_t)qword_457768); /*0x2a1b54*/
          *(_DWORD *)(a1 + 16) = dword_457764; /*0x2a1b8c*/
          __errnum = pthread_create( /*0x2a1bb0*/
                       a1: (pthread_t *)&qword_457770,
                       a2: &v12,
                       a3: (void *(__cdecl *)(void *))sub_2A09BC,
                       a4: "Crash Handler (Primary)");
          if ( __errnum == 0 ) /*0x2a1bdc*/
          {
            pthread_attr_destroy(a1: &v12); /*0x2a1c28*/
            dword_457760 = pthread_mach_thread_np(a1: (pthread_t)qword_457770); /*0x2a1c3c*/
            *(_DWORD *)(a1 + 12) = dword_457760; /*0x2a1c70*/
            v7 = 1; /*0x2a1c80*/
            return v7 & 1; /*0x2a1c98*/
          }
          strerror(__errnum); /*0x2a1bf0*/
        }
      }
      goto LABEL_9; /*0x2a1c20*/
    }
    mach_error_string(error_value: exception_ports); /*0x2a17b8*/
  }
LABEL_9:
  if ( (v5 & 1) != 0 ) /*0x2a1ce4*/
    pthread_attr_destroy(a1: &v12); /*0x2a1cf8*/
  sub_2A233C(); /*0x2a1d2c*/
  v7 = 0; /*0x2a1d3c*/
  return v7 & 1; /*0x2a1dd4*/
}
