#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

int main(void) {
  lua_State *L = lua_open();
  if (!L)
    return 1;
  luaopen_base(L);
  lua_close(L);
  return 0;
}
