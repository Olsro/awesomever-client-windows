/* AwesomEver module: rewrites one dead 'visit the store' link to the real Steam store page; every other link opens unchanged.
 */
#include "store_url.h"
#include <string.h>
int av_store_url(const char *input,char *output,size_t capacity) {
    static const char old[]="http://awesomenauts.com/carousel-redirect.html#http://store.steampowered.com/bundle/";
    static const char direct[]="https://store.steampowered.com/bundle/";
    if(!input||!output||strncmp(input,old,sizeof(old)-1))return 0;
    const char *id=input+sizeof(old)-1;size_t length=0;
    if(*id<'1'||*id>'9')return 0;
    while(length<10&&id[length]>='0'&&id[length]<='9')length++;
    if(id[length]||capacity<sizeof(direct)+length)return 0;
    memcpy(output,direct,sizeof(direct)-1);memcpy(output+sizeof(direct)-1,id,length+1);
    return 1;
}
