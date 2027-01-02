#include <google/protobuf/struct.pb.h>
#include <google/protobuf/util/json_util.h>
#include <string>

int main() {
  google::protobuf::Struct s;
  std::string out;
  if (!google::protobuf::util::JsonStringToMessage("{\"a\":1}", &s).ok())
    return 1;
  return google::protobuf::util::MessageToJsonString(s, &out).ok() ? 0 : 1;
}
