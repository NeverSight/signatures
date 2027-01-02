#include <boost/filesystem.hpp>
#include <boost/program_options.hpp>
#include <boost/regex.hpp>
#include <boost/date_time/gregorian/gregorian.hpp>

int main(int argc, char **argv) {
  boost::program_options::options_description desc("options");
  desc.add_options()("help", "help");
  boost::program_options::variables_map vm;
  boost::program_options::store(boost::program_options::parse_command_line(argc, argv, desc), vm);
  boost::regex re("a+b");
  boost::gregorian::date d = boost::gregorian::from_string("2020-01-02");
  return boost::filesystem::exists(".") && boost::regex_match("aab", re) && d.year() == 2020 ? 0 : 1;
}
