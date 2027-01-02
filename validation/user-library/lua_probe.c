#include <lauxlib.h>
#include <lua.h>
#include <lualib.h>

int main(void) {
  lua_State *L = luaL_newstate();
  if (!L)
    return 1;
  luaL_openlibs(L);
  lua_close(L);
  return 0;
}
