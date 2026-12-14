#include <openssl/ssl.h>
#include <openssl/err.h>
#include <netinet/in.h>
#include <unistd.h>
#include <string.h>
#include <signal.h>
#include <stdlib.h>
int main(void){
  signal(SIGCHLD,SIG_IGN);
  SSL_library_init(); SSL_load_error_strings(); OpenSSL_add_all_algorithms();
  SSL_CTX*ctx=SSL_CTX_new(SSLv23_server_method());
  if(!ctx){ERR_print_errors_fp(stderr);return 1;}
  if(SSL_CTX_use_certificate_file(ctx,"/cert.pem",SSL_FILETYPE_PEM)<=0){ERR_print_errors_fp(stderr);return 1;}
  if(SSL_CTX_use_PrivateKey_file(ctx,"/key.pem",SSL_FILETYPE_PEM)<=0){ERR_print_errors_fp(stderr);return 1;}
  int s=socket(AF_INET,SOCK_STREAM,0); int opt=1; setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof opt);
  struct sockaddr_in a; memset(&a,0,sizeof a); a.sin_family=AF_INET; a.sin_addr.s_addr=INADDR_ANY;
  a.sin_port=htons(atoi(getenv("PORT")?getenv("PORT"):"443"));
  if(bind(s,(struct sockaddr*)&a,sizeof a)){perror("bind");return 1;} listen(s,16);
  for(;;){ int c=accept(s,0,0); if(c<0)continue; if(fork()==0){ SSL*ssl=SSL_new(ctx); SSL_set_fd(ssl,c);
    if(SSL_accept(ssl)>0){const char*r="HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>heartbleed lab</h1>\n"; SSL_write(ssl,r,strlen(r));}
    SSL_shutdown(ssl); SSL_free(ssl); close(c); _exit(0);} close(c);}
}
