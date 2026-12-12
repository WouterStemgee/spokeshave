export async function all(prisma: any) {
  return prisma.user.findMany();
}
