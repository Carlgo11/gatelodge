import { join } from "node:path";

const { scripts } = await Bun.file(join(import.meta.dir, "../../package.json")).json();
const pinned = /cerbos\/cerbos:\S+/.exec(scripts["test:policy"])?.[0];
/** The pinned version. CERBOS_IMAGE tries another one. */
export const image: string = process.env.CERBOS_IMAGE ?? pinned ?? "";
if (!image) throw new Error("No Cerbos image");

export interface Report {
  compileErrors?: { errors?: { file: string }[] };
  suites?: {
    error?: string;
    testCases?: {
      name: string;
      principals: {
        resources: {
          name: string;
          actions: {
            details: { success?: { effect: string }; failure?: { actual: string } };
          }[];
        }[];
      }[];
    }[];
  }[];
}
/** Compiles a folder and runs the tests in it. */
export async function compile(folder: string): Promise<Report> {
  const { stdout, stderr } =
    await Bun.$`docker run --rm --network none -v ${folder}:/policies:ro ${image} compile --output=json /policies`
      .nothrow()
      .quiet();
  try {
    return JSON.parse(stdout.toString());
  } catch {
    throw new Error(`Cerbos said: ${stdout}${stderr}`);
  }
}
