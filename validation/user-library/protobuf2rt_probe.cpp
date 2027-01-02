#include <google/protobuf/descriptor.pb.h>
#include <google/protobuf/dynamic_message.h>
#include <google/protobuf/text_format.h>
#include <string>

int main() {
  google::protobuf::DynamicMessageFactory factory;
  google::protobuf::Message *message =
      factory.GetPrototype(google::protobuf::FileDescriptorProto::descriptor())->New();
  std::string out;
  bool ok = google::protobuf::TextFormat::ParseFromString("name: \"probe\"", message) &&
            google::protobuf::TextFormat::PrintToString(*message, &out);
  delete message;
  return ok ? 0 : 1;
}
