#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <themis/secure_session.h>
#include "soter/soter_container.h"
static uint8_t cp[]={0x52,0x45,0x43,0x32,0x00,0x00,0x00,0x2d,0x51,0xf4,0xaa,0x72,0x00,0x9f,0x0f,0x09,0xce,0xbe,0x09,0x33,0xc2,0x5e,0x9a,0x05,0x99,0x53,0x9d,0xb2,0x32,0xa2,0x34,0x64,0x7a,0xde,0xde,0x83,0x8f,0x65,0xa9,0x2a,0x14,0x6d,0xaa,0x90,0x01};
static int gk(const void*i,size_t n,void*b,size_t m,void*u){(void)i;(void)n;(void)b;(void)m;(void)u;return 0;}
int main(void){
  /* build a TSSC blob with the exact required layout, valid CRC, from soter helpers */
  uint8_t b[12+48]; memset(b,0,sizeof b); memcpy(b,"TSSC",4);
  soter_container_hdr_t*h=(soter_container_hdr_t*)b;
  soter_container_set_data_size(h,48);
  soter_update_container_checksum(h);
  secure_session_user_callbacks_t cb; memset(&cb,0,sizeof cb); cb.get_public_key_for_id=gk;
  secure_session_t*s=secure_session_create("c",1,cp,sizeof cp,&cb);
  themis_status_t r=secure_session_load(s,b,sizeof b,&cb);
  printf("load -> %d, is_established -> %d\n", r, secure_session_is_established(s));
  return 0;
}
